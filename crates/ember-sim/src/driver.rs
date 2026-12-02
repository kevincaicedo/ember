//! The simulator's I/O driver: InfinityDB's `BackendDriver` over InfinityDB's simulated disk.
//!
//! The disk is `inf_log::fs::sim::SimDisk`, the same model InfinityDB's own simulator uses.
//! A write lands in its page cache, an fsync makes the file durable, and a power cut loses,
//! tears and reorders what no fsync covered, sector by sector.
//!
//! The driver adds time: each completion arrives a seeded number of loop iterations after
//! its op was submitted. It models the log's two ops only. InfinityDB's own `SimDriver` also
//! models the network, and lives in a crate that depends on `inf-server`; Ember moves onto
//! it when it no longer does (ADR-0001 D5).

use std::io;

use inf_alloc::BufferPool;
use inf_foundation::FileOffset;
use inf_log::fs::sim::SimDisk;
use inf_runtime::{
    BackendDriver, Capabilities, Completion, CompletionResult, CompletionToken, IoOp, RawFd,
    SubmitStats, Wait, WriteBarrier,
};

use crate::rng::Rng;

enum Event {
    /// The write's bytes reach the file's page cache.
    Write {
        fd: RawFd,
        token: CompletionToken,
        offset: FileOffset,
        bytes: Vec<u8>,
        fsync: Option<CompletionToken>,
    },
    /// The linked fsync runs.
    Sync { fd: RawFd, token: CompletionToken },
}

struct Scheduled {
    due: u64,
    order: u64,
    event: Event,
}

/// See the module documentation.
pub struct SimDriver {
    disk: SimDisk,
    rng: Rng,
    max_delay: u64,
    tick: u64,
    order: u64,
    scheduled: Vec<Scheduled>,
    /// Ops pushed since the last submit.
    queued: u64,
    written_end: u64,
    synced_end: u64,
    /// What the last submit carried and reaped.
    last: SubmitStats,
}

impl SimDriver {
    /// A driver on `disk` whose completions arrive between 1 and `1 + max_delay` iterations
    /// after their op was submitted, chosen by `seed`.
    #[must_use]
    pub fn new(disk: SimDisk, seed: u64, max_delay: u64) -> SimDriver {
        SimDriver {
            disk,
            rng: Rng::new(seed),
            max_delay,
            tick: 0,
            order: 0,
            scheduled: Vec::new(),
            queued: 0,
            written_end: 0,
            synced_end: 0,
            last: SubmitStats::default(),
        }
    }

    /// The same driver for a file that already holds `len` durable bytes, as after a
    /// restart.
    #[must_use]
    pub fn resumed_at(mut self, len: u64) -> SimDriver {
        self.written_end = len;
        self.synced_end = len;
        self
    }

    /// How many bytes of the log file an fsync has covered. A power cut cannot take them.
    #[must_use]
    pub fn synced_len(&self) -> u64 {
        self.synced_end
    }

    /// The disk the driver writes to.
    #[must_use]
    pub fn disk(&self) -> &SimDisk {
        &self.disk
    }

    fn schedule(&mut self, event: Event) {
        let due = self.tick + 1 + self.rng.below(self.max_delay + 1);
        self.order += 1;
        self.scheduled.push(Scheduled { due, order: self.order, event });
    }

    fn fire(&mut self, event: Event, out: &mut Vec<Completion>) {
        match event {
            Event::Write { fd, token, offset, bytes, fsync } => {
                match self.disk.driver_write_at(fd, offset, &bytes) {
                    Ok(()) => {
                        let end = offset.bytes().saturating_add(bytes.len() as u64);
                        self.written_end = self.written_end.max(end);
                        out.push(Completion { token, result: CompletionResult::LogWritten });
                        if let Some(token) = fsync {
                            self.schedule(Event::Sync { fd, token });
                        }
                    }
                    Err(error) => {
                        out.push(Completion { token, result: failure(&error) });
                        // A failed write cancels its linked fsync: never a sync past a
                        // failed write (the `IoOp::LogWrite` contract).
                        if let Some(token) = fsync {
                            let result =
                                CompletionResult::Error { errno: libc_ecanceled(), buf: None };
                            out.push(Completion { token, result });
                        }
                    }
                }
            }
            Event::Sync { fd, token } => {
                let result = match self.disk.driver_fdatasync(fd) {
                    Ok(()) => {
                        self.synced_end = self.written_end;
                        CompletionResult::Synced
                    }
                    Err(error) => failure(&error),
                };
                out.push(Completion { token, result });
            }
        }
    }
}

/// `ECANCELED`, which is 125 on Linux and 89 on macOS.
const fn libc_ecanceled() -> i32 {
    if cfg!(target_os = "macos") { 89 } else { 125 }
}

fn failure(error: &io::Error) -> CompletionResult {
    // 5 is `EIO` on every platform Ember runs on.
    CompletionResult::Error { errno: error.raw_os_error().unwrap_or(5), buf: None }
}

impl BackendDriver for SimDriver {
    #[allow(unsafe_code, reason = "reads the frame the log handed over by address (see SAFETY)")]
    fn push(&mut self, op: IoOp) {
        let IoOp::LogWrite { fd, offset, data, token, barrier } = op else {
            panic!("the simulator's driver models the log only, and was handed {op:?}");
        };
        // SAFETY: `StableBytes` promises the range stays live, in place and unmodified until
        // the op's terminal completion. The driver copies it here, before any completion.
        let bytes =
            unsafe { std::slice::from_raw_parts(data.as_ptr(), data.len() as usize) }.to_vec();
        let fsync = match barrier {
            WriteBarrier::LinkedFsync { fsync_token } => Some(fsync_token),
            WriteBarrier::None => None,
            WriteBarrier::WriteThrough => {
                panic!("the simulator's driver does not model write-through barriers")
            }
        };
        self.queued += 1;
        self.schedule(Event::Write { fd, token, offset, bytes, fsync });
    }

    fn submit_and_reap(
        &mut self,
        _pool: &mut BufferPool,
        _wait: Wait,
        out: &mut Vec<Completion>,
    ) -> io::Result<usize> {
        self.tick += 1;
        let before = out.len();
        // Events due now, in the order they were scheduled. A write that fires here
        // schedules its fsync for a later tick, so one pass is enough.
        let tick = self.tick;
        let (mut due, later): (Vec<Scheduled>, Vec<Scheduled>) =
            std::mem::take(&mut self.scheduled).into_iter().partition(|s| s.due <= tick);
        self.scheduled = later;
        due.sort_by_key(|s| (s.due, s.order));
        for scheduled in due {
            self.fire(scheduled.event, out);
        }
        let reaped = out.len() - before;
        self.last = SubmitStats { syscalls: 1, sqes: self.queued, cqes: reaped as u64 };
        self.queued = 0;
        Ok(reaped)
    }

    fn register_pool(&mut self, _pool: &mut BufferPool) -> io::Result<()> {
        Ok(())
    }

    fn capabilities(&self) -> Capabilities {
        Capabilities {
            backend: "ember-sim",
            multishot_accept: false,
            multishot_recv: false,
            provided_buffers: false,
            fixed_buffers: false,
            single_issuer: false,
            defer_taskrun: false,
            performance_tier: false,
        }
    }

    fn submit_stats(&self) -> SubmitStats {
        self.last
    }
}
