//! The kernel on a cell: [`KernelPlane`] connects [`Kernel`] to InfinityDB's loop and to the
//! log, with the step mapping phase M0.1 proved (ADR-0001 D7).
//!
//! | Loop step | What the plane does |
//! |---|---|
//! | `on_completion` | Hands log completions to the log |
//! | `on_timer` | Notes that the one loop timer fired |
//! | `parse_execute` | Fires due timers, starts slices, moves the loop timer |
//! | `seal_log` | Seals the kernel's staged records into one batch and stages it in the log |
//! | `respond` | Tells the kernel what became durable, which releases what waited for it |

use std::collections::VecDeque;

use ember_types::Lsn;
use inf_foundation::time::Nanos;
use inf_runtime::{
    CellPlane, Completion, GroupClass, LoopCx, TimerArm, TimerNotice, TimerOutcome, TimerOwner,
};

use crate::devlog::{DevLog, StageError};
use crate::kernel::{Kernel, Outbound, SealedBatch};

/// How much one loop iteration may do (ADR-0001 D7).
#[derive(Copy, Clone, Debug)]
pub struct CellLimits {
    /// The most slices started in one iteration.
    pub slices_per_iteration: u32,
    /// The most timers fired in one iteration.
    pub timers_per_iteration: u32,
    /// The most aprocs looked at in one iteration when the cell has aprocs to park.
    pub park_scan_per_iteration: u32,
}

impl Default for CellLimits {
    fn default() -> CellLimits {
        CellLimits {
            slices_per_iteration: 32,
            timers_per_iteration: 64,
            park_scan_per_iteration: 64,
        }
    }
}

/// See the module documentation.
pub struct KernelPlane {
    kernel: Kernel,
    log: DevLog,
    limits: CellLimits,
    wheel_timer: TimerOwner,
    armed: Option<(Nanos, TimerArm)>,
    /// A sealed batch the log had no room for yet.
    pending: Option<SealedBatch>,
    /// Batches in the log that are not durable yet: the log's LSN, and the batch's last
    /// `sseq`.
    in_log: VecDeque<(Lsn, u64)>,
    failed: bool,
    timer_fires: u64,
}

impl KernelPlane {
    /// A plane for `kernel` that writes to `log` and uses `wheel_timer`, the one loop timer
    /// position the cell reserved for Ember before the loop was built.
    #[must_use]
    pub fn new(
        kernel: Kernel,
        log: DevLog,
        wheel_timer: TimerOwner,
        limits: CellLimits,
    ) -> KernelPlane {
        KernelPlane {
            kernel,
            log,
            limits,
            wheel_timer,
            armed: None,
            pending: None,
            in_log: VecDeque::new(),
            failed: false,
            timer_fires: 0,
        }
    }

    /// The kernel, to read.
    #[must_use]
    pub fn kernel(&self) -> &Kernel {
        &self.kernel
    }

    /// The kernel, to hand it a request or an answer. In M0.6 the edge does this from
    /// inside the loop.
    pub fn kernel_mut(&mut self) -> &mut Kernel {
        &mut self.kernel
    }

    /// Takes what the kernel released since the last call.
    pub fn take_outbound(&mut self) -> Vec<Outbound> {
        self.kernel.take_outbound()
    }

    /// Whether the plane stopped: the log failed, or a seam did not behave as expected.
    #[must_use]
    pub fn failed(&self) -> bool {
        self.failed || self.log.failed() || self.kernel.failed()
    }

    /// Whether nothing is running, staged, or on its way to the disk.
    #[must_use]
    pub fn settled(&self) -> bool {
        self.kernel.settled()
            && self.pending.is_none()
            && self.in_log.is_empty()
            && self.log.is_idle()
    }

    /// How many times the loop timer fired.
    #[must_use]
    pub fn timer_fires(&self) -> u64 {
        self.timer_fires
    }

    /// Keeps the cell's one loop timer at the kernel's earliest deadline (ADR-0001 D8).
    fn rearm(&mut self, cx: &mut LoopCx<'_>) {
        let earliest = self.kernel.next_deadline();
        if earliest == self.armed.as_ref().map(|(deadline, _)| *deadline) {
            return;
        }
        match earliest {
            Some(deadline) => match cx.timers().arm(&self.wheel_timer, deadline) {
                Ok(arm) => self.armed = Some((deadline, arm)),
                Err(_) => self.failed = true,
            },
            None => {
                if let Some((_, arm)) = self.armed.take() {
                    let _ = cx.timers().cancel(&arm);
                }
            }
        }
    }
}

impl CellPlane for KernelPlane {
    fn on_completion(&mut self, _cx: &mut LoopCx<'_>, completion: Completion) {
        // The log is the only I/O the plane does in M0.
        if self.log.on_completion(completion).is_some() {
            self.failed = true;
        }
    }

    fn on_timer<'n>(&mut self, _cx: &mut LoopCx<'_>, _notice: &'n TimerNotice) -> TimerOutcome<'n> {
        // The loop consumed the arm. `parse_execute` fires what is due and arms again.
        self.armed = None;
        self.timer_fires += 1;
        TimerOutcome::Complete
    }

    fn parse_execute(&mut self, cx: &mut LoopCx<'_>) {
        if self.failed() {
            return;
        }
        self.kernel.fire_timers(cx.now, self.limits.timers_per_iteration as usize);
        let started = self.kernel.run(cx.now, self.limits.slices_per_iteration);
        cx.charge(GroupClass::Foreground, started);
        self.rearm(cx);
    }

    fn maintain(&mut self, cx: &mut LoopCx<'_>) {
        if self.failed() {
            return;
        }
        // Eviction is maintenance work (ADR-0001 D1): it never takes a slice's turn.
        let parked = self.kernel.park(cx.now, self.limits.park_scan_per_iteration as usize);
        cx.charge(GroupClass::Maintenance, u32::try_from(parked).unwrap_or(u32::MAX));
    }

    fn seal_log(&mut self, cx: &mut LoopCx<'_>) {
        if self.failed() {
            return;
        }
        if self.pending.is_none() {
            self.pending = self.kernel.seal(cx.now);
        }
        // One batch per iteration: the cell has one shard. A full log keeps the batch for
        // the next iteration. Any other refusal stops the plane.
        if let Some(batch) = self.pending.take() {
            match self.log.stage(batch.shard, batch.owner_epoch, &batch.bytes) {
                Ok(lsn) => self.in_log.push_back((lsn, batch.sseq_last)),
                Err(StageError::Full) => self.pending = Some(batch),
                Err(StageError::Failed | StageError::TooLarge) => self.failed = true,
            }
        }
        self.log.seal(cx);
    }

    fn respond(&mut self, _cx: &mut LoopCx<'_>) {
        if self.failed() {
            return;
        }
        let durable = self.log.durable();
        while self.in_log.front().is_some_and(|(lsn, _)| *lsn <= durable) {
            if let Some((_, sseq)) = self.in_log.pop_front() {
                self.kernel.on_durable(sseq);
            }
        }
    }

    fn before_park(&mut self) -> bool {
        !self.failed()
            && (self.kernel.has_work() || self.pending.is_some() || self.log.wants_seal())
    }
}
