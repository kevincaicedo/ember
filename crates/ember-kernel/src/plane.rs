//! The M0.1 seam spike: a trivial `EmberPlane` on InfinityDB's `CellPlane`.
//!
//! How Ember's steps map onto the loop's steps (ADR-0001 D1), as this file implements them:
//!
//! | Loop step | What the plane does |
//! |---|---|
//! | `on_completion` | Hands the log's completions to the log. Only `Synced` moves the durable watermark |
//! | `on_timer` | The one loop timer of the cell fired (D8). The wheel is drained in `parse_execute` |
//! | `parse_execute` | Drains due wheel entries, then picks and runs slices until Ember's own budget is spent (D7) |
//! | `seal_log` | Stages the iteration's records as one batch, then lets the log seal one frame with a linked fsync |
//! | `respond` | Releases the acknowledgements the durable watermark covers |
//!
//! What is a toy here: an aproc is a mailbox, a slice consumes one message and writes one
//! fixed-size record, and the record format is not ADR-0004's. The containers are `std`
//! ones; cell code moves to InfinityDB's capped containers in M0.3. The log is real: the
//! plane writes through [`DevLog`], the same path the kernel will use.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use ember_types::{APID_BYTES, Apid, Lsn};
use inf_foundation::time::Nanos;
use inf_runtime::{
    CellPlane, Completion, GroupClass, LoopCx, RawFd, TimerArm, TimerNotice, TimerOutcome,
    TimerOwner,
};

use crate::devlog::{DevLog, StageError};

/// One client message for an aproc, as the spike models it.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Message {
    /// The client's id for the message, unique within its aproc.
    pub id: u64,
    /// The work units the slice that consumes it costs (D7). Never wall-clock time.
    pub cost: u32,
    /// How long the aproc sleeps after the turn, before its next message may run.
    pub then_sleep: Option<Nanos>,
}

/// A committed turn the client was told about.
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Ack {
    /// The turn's record: its number in the order slices ran.
    pub seq: u64,
    /// The aproc that ran the turn.
    pub apid: Apid,
    /// The message the turn consumed.
    pub message: u64,
}

/// One slice the plane ran, for the simulator's trace.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct SliceRun {
    /// The aproc.
    pub apid: Apid,
    /// The message the slice consumed.
    pub message: u64,
    /// The number of the record the slice wrote.
    pub seq: u64,
    /// The loop's time when the slice ran.
    pub at: Nanos,
    /// The plane's iteration count when the slice ran.
    pub iteration: u64,
}

/// A planted bug (milestone rule 5): each one must turn its oracle red.
#[cfg(feature = "canary")]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Canary {
    /// Acknowledge a turn as soon as it is staged, before its frame is durable. Oracle O1
    /// must catch it.
    AckBeforeDurable,
}

/// The plane's limits.
#[derive(Copy, Clone, Debug)]
pub struct PlaneConfig {
    /// Work units of slices one iteration may run (D7). The last slice of an iteration may
    /// pass the limit by less than its own cost.
    pub slice_units_per_iteration: u32,
    /// Wheel entries one iteration may wake (D8).
    pub wheel_drains_per_iteration: u32,
    /// The planted bug to run with, if any.
    #[cfg(feature = "canary")]
    pub canary: Option<Canary>,
}

impl Default for PlaneConfig {
    fn default() -> PlaneConfig {
        PlaneConfig {
            slice_units_per_iteration: 64,
            wheel_drains_per_iteration: 64,
            #[cfg(feature = "canary")]
            canary: None,
        }
    }
}

/// Counters the spike's checks read.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct PlaneStats {
    /// Slices run in total.
    pub slices: u64,
    /// The most work units any one iteration ran.
    pub max_units_in_iteration: u32,
    /// Times the loop timer was armed or moved.
    pub loop_timer_arms: u64,
    /// Times the loop timer fired.
    pub loop_timer_fires: u64,
}

/// The M0.1 plane. See the module documentation.
pub struct EmberPlane {
    config: PlaneConfig,
    wheel_timer: TimerOwner,
    log: DevLog,
    iteration: u64,
    failed: bool,

    mailboxes: BTreeMap<Apid, VecDeque<Message>>,
    run_queue: VecDeque<Apid>,
    queued: BTreeSet<Apid>,
    sleeping: BTreeSet<Apid>,
    /// Ember's own timer wheel: deadline in nanoseconds, then the aproc.
    wheel: BTreeSet<(u64, Apid)>,
    /// The deadline the cell's one loop timer is armed at.
    armed: Option<(u64, TimerArm)>,

    last_seq: u64,
    /// This iteration's records, not yet handed to the log as a batch.
    buffer: Vec<u8>,
    buffered: Vec<Ack>,
    /// Acknowledgements whose batch is staged, with the batch's LSN.
    waiting: VecDeque<(Lsn, Ack)>,
    released: Vec<Ack>,

    trace: Vec<SliceRun>,
    stats: PlaneStats,
}

impl EmberPlane {
    /// A plane that writes its log to `log_fd` and wakes sleepers through `wheel_timer`, the
    /// one loop timer position the cell reserved for Ember before the loop was built.
    #[must_use]
    pub fn new(config: PlaneConfig, wheel_timer: TimerOwner, log_fd: RawFd) -> EmberPlane {
        EmberPlane {
            config,
            wheel_timer,
            log: DevLog::new(log_fd),
            iteration: 0,
            failed: false,
            mailboxes: BTreeMap::new(),
            run_queue: VecDeque::new(),
            queued: BTreeSet::new(),
            sleeping: BTreeSet::new(),
            wheel: BTreeSet::new(),
            armed: None,
            last_seq: 0,
            buffer: Vec::new(),
            buffered: Vec::new(),
            waiting: VecDeque::new(),
            released: Vec::new(),
            trace: Vec::new(),
            stats: PlaneStats::default(),
        }
    }

    /// Appends `message` to the mailbox of `apid`. In M0.6 the edge does this.
    pub fn post(&mut self, apid: Apid, message: Message) {
        self.mailboxes.entry(apid).or_default().push_back(message);
        self.make_runnable(apid);
    }

    /// The acknowledgements released since the last call: what a client has now seen.
    pub fn take_acks(&mut self) -> Vec<Ack> {
        std::mem::take(&mut self.released)
    }

    /// Every slice run so far, in order.
    #[must_use]
    pub fn trace(&self) -> &[SliceRun] {
        &self.trace
    }

    /// The plane's counters.
    #[must_use]
    pub fn stats(&self) -> PlaneStats {
        self.stats
    }

    /// The log's durable watermark: every batch at or below it is on stable storage.
    #[must_use]
    pub fn durable(&self) -> Lsn {
        self.log.durable()
    }

    /// Whether the plane stopped after an I/O error or a broken expectation of a seam. A
    /// stopped plane runs no slice and releases no acknowledgement.
    #[must_use]
    pub fn failed(&self) -> bool {
        self.failed || self.log.failed()
    }

    /// Whether nothing is left to do: no message, no sleeper, no staged or unsynced record,
    /// no acknowledgement waiting.
    #[must_use]
    pub fn quiescent(&self) -> bool {
        self.mailboxes.values().all(VecDeque::is_empty)
            && self.wheel.is_empty()
            && self.buffer.is_empty()
            && self.log.is_idle()
            && self.waiting.is_empty()
    }

    fn make_runnable(&mut self, apid: Apid) {
        let has_message = self.mailboxes.get(&apid).is_some_and(|mailbox| !mailbox.is_empty());
        if has_message && !self.sleeping.contains(&apid) && self.queued.insert(apid) {
            self.run_queue.push_back(apid);
        }
    }

    /// D8: wake the aprocs whose deadline has passed, a bounded number per iteration.
    fn drain_wheel(&mut self, now: u64) {
        for _ in 0..self.config.wheel_drains_per_iteration {
            let Some(&(deadline, apid)) = self.wheel.first() else { break };
            if deadline > now {
                break;
            }
            self.wheel.pop_first();
            self.sleeping.remove(&apid);
            self.make_runnable(apid);
        }
    }

    /// D7: pick and run slices until this iteration's budget of work units is spent.
    fn run_slices(&mut self, cx: &mut LoopCx<'_>) {
        let now = cx.now;
        let mut budget = self.config.slice_units_per_iteration;
        let mut units: u32 = 0;
        while budget > 0 {
            let Some(apid) = self.run_queue.pop_front() else { break };
            self.queued.remove(&apid);
            let Some(message) = self.mailboxes.get_mut(&apid).and_then(VecDeque::pop_front) else {
                continue;
            };
            let Some(seq) = self.last_seq.checked_add(1) else {
                self.failed = true;
                break;
            };
            self.last_seq = seq;
            encode_spike_record(&mut self.buffer, seq, apid, message.id);
            self.buffered.push(Ack { seq, apid, message: message.id });
            self.trace.push(SliceRun {
                apid,
                message: message.id,
                seq,
                at: now,
                iteration: self.iteration,
            });
            self.stats.slices += 1;

            // InfinityDB keeps the account; Ember does the gating.
            let cost = message.cost.max(1);
            cx.charge(GroupClass::Foreground, cost);
            budget = budget.saturating_sub(cost);
            units = units.saturating_add(cost);

            match message.then_sleep {
                Some(sleep) => {
                    self.sleeping.insert(apid);
                    self.wheel.insert((now.saturating_add(sleep).0, apid));
                }
                None => self.make_runnable(apid),
            }
        }
        self.stats.max_units_in_iteration = self.stats.max_units_in_iteration.max(units);
    }

    /// D8: keep the cell's one loop timer at the wheel's earliest deadline.
    fn rearm(&mut self, cx: &mut LoopCx<'_>) {
        let earliest = self.wheel.first().map(|&(deadline, _)| deadline);
        let armed = self.armed.map(|(deadline, _)| deadline);
        if earliest == armed {
            return;
        }
        match earliest {
            // Arming replaces the owner's arm, so one position serves the whole wheel.
            Some(deadline) => match cx.timers().arm(&self.wheel_timer, Nanos(deadline)) {
                Ok(arm) => {
                    self.armed = Some((deadline, arm));
                    self.stats.loop_timer_arms += 1;
                }
                Err(_) => self.failed = true,
            },
            None => {
                if let Some((_, arm)) = self.armed.take() {
                    let _ = cx.timers().cancel(&arm);
                }
            }
        }
    }

    /// The highest batch LSN `respond` may acknowledge.
    fn ack_ceiling(&self) -> Lsn {
        #[cfg(feature = "canary")]
        if self.config.canary == Some(Canary::AckBeforeDurable) {
            return self.log.last_staged();
        }
        self.log.durable()
    }
}

impl CellPlane for EmberPlane {
    fn on_completion(&mut self, _cx: &mut LoopCx<'_>, completion: Completion) {
        // The spike does no I/O but the log's, so a completion the log does not take is a
        // broken expectation of the seam.
        if self.log.on_completion(completion).is_some() {
            self.failed = true;
        }
    }

    fn on_timer<'n>(&mut self, _cx: &mut LoopCx<'_>, _notice: &'n TimerNotice) -> TimerOutcome<'n> {
        // The loop consumed the arm. `parse_execute` drains the wheel and arms again.
        self.armed = None;
        self.stats.loop_timer_fires += 1;
        TimerOutcome::Complete
    }

    fn parse_execute(&mut self, cx: &mut LoopCx<'_>) {
        self.iteration += 1;
        if self.failed {
            return;
        }
        self.drain_wheel(cx.now.0);
        self.run_slices(cx);
        self.rearm(cx);
    }

    fn seal_log(&mut self, cx: &mut LoopCx<'_>) {
        if self.failed {
            return;
        }
        // One batch per iteration (the spike has one shard). A full log keeps the records
        // buffered for the next iteration; any other refusal stops the plane.
        if !self.buffer.is_empty() {
            match self.log.stage(0, 1, &self.buffer) {
                Ok(lsn) => {
                    self.buffer.clear();
                    self.waiting.extend(self.buffered.drain(..).map(|ack| (lsn, ack)));
                }
                Err(StageError::Full) => {}
                Err(StageError::Failed | StageError::TooLarge) => self.failed = true,
            }
        }
        self.log.seal(cx);
    }

    fn respond(&mut self, _cx: &mut LoopCx<'_>) {
        if self.failed || self.log.failed() {
            return;
        }
        let ceiling = self.ack_ceiling();
        while self.waiting.front().is_some_and(|(lsn, _)| *lsn <= ceiling) {
            if let Some((_, ack)) = self.waiting.pop_front() {
                self.released.push(ack);
            }
        }
    }

    fn before_park(&mut self) -> bool {
        // Work the loop cannot see: runnable aprocs, and records waiting for a frame.
        !self.failed
            && (!self.run_queue.is_empty() || !self.buffer.is_empty() || self.log.wants_seal())
    }
}

/// The size of one spike record: record number, apid, message id.
pub const SPIKE_RECORD_BYTES: usize = 8 + APID_BYTES + 8;

/// One record of the spike's log. **Not the v1 format**: ADR-0004's records arrive in M0.2.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct SpikeRecord {
    /// The record's number in the order slices ran.
    pub seq: u64,
    /// The aproc whose turn it records.
    pub apid: Apid,
    /// The message the turn consumed.
    pub message: u64,
}

/// A log image that ends inside a record, or holds an apid that is not one.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct TornTail {
    /// The offset of the first byte that does not decode.
    pub at: usize,
}

fn encode_spike_record(out: &mut Vec<u8>, seq: u64, apid: Apid, message: u64) {
    out.extend_from_slice(&seq.to_le_bytes());
    out.extend_from_slice(&apid.to_bytes());
    out.extend_from_slice(&message.to_le_bytes());
}

/// Decodes the bytes of one batch written by the spike plane.
///
/// # Errors
/// [`TornTail`] when the image does not end on a record boundary or a record does not decode.
pub fn decode_spike_records(image: &[u8]) -> Result<Vec<SpikeRecord>, TornTail> {
    let mut records = Vec::with_capacity(image.len() / SPIKE_RECORD_BYTES);
    let mut chunks = image.chunks_exact(SPIKE_RECORD_BYTES);
    for (index, chunk) in chunks.by_ref().enumerate() {
        let at = index * SPIKE_RECORD_BYTES;
        let (seq, rest) = chunk.split_at(8);
        let (apid, message) = rest.split_at(APID_BYTES);
        let (Ok(seq), Ok(apid), Ok(message)) = (
            <[u8; 8]>::try_from(seq),
            <[u8; APID_BYTES]>::try_from(apid),
            <[u8; 8]>::try_from(message),
        ) else {
            return Err(TornTail { at });
        };
        let Ok(apid) = Apid::from_bytes(apid) else {
            return Err(TornTail { at });
        };
        records.push(SpikeRecord {
            seq: u64::from_le_bytes(seq),
            apid,
            message: u64::from_le_bytes(message),
        });
    }
    if !chunks.remainder().is_empty() {
        return Err(TornTail { at: image.len() - chunks.remainder().len() });
    }
    Ok(records)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn spike_records_round_trip_and_a_torn_tail_is_reported() {
        let apid = Apid::new(1, 2, 3, 4).expect("in range");
        let mut image = Vec::new();
        encode_spike_record(&mut image, 1, apid, 10);
        encode_spike_record(&mut image, 2, apid, 11);
        let records = decode_spike_records(&image).expect("whole records");
        assert_eq!(
            records,
            vec![
                SpikeRecord { seq: 1, apid, message: 10 },
                SpikeRecord { seq: 2, apid, message: 11 },
            ]
        );
        image.pop();
        assert_eq!(decode_spike_records(&image), Err(TornTail { at: SPIKE_RECORD_BYTES }));
    }
}
