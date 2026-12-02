//! The seam spike's scenario and checks (phase M0.1).
//!
//! One seed makes one run: a set of aprocs, messages posted over time, completions that
//! arrive late, and then a power cut, either at a seeded iteration or after the run
//! finishes. The run uses InfinityDB's real `CellLoop`, timer set, executor, virtual clock
//! and simulated disk. Only the driver that connects them is Ember's own.
//!
//! The checks look at the run from outside the plane. They read what the client saw and
//! what the disk holds after the power cut, through the log's recovery:
//!
//! - **Acked means durable** (oracle O1 in miniature): every acknowledgement a client saw
//!   names a record that recovery finds.
//! - **Each message once** (O10 in miniature): no message is acknowledged twice, and when a
//!   run finishes every posted message is acknowledged and recovered.
//! - **Sleepers wake on time** (ADR-0001 D8): a slice never runs before its aproc's sleep
//!   ends.
//! - **Bounded iterations** (D7): no iteration runs more work units than its budget plus
//!   one slice.
//! - **Fail-stop**: after an injected write error the plane stops, and acknowledges nothing
//!   more.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::rc::Rc;

#[cfg(feature = "canary")]
use ember_kernel::Canary;
use ember_kernel::devlog;
use ember_kernel::{Ack, EmberPlane, Message, PlaneConfig, decode_spike_records};
use ember_types::{Apid, SLOTS_PER_GROUP};
use inf_alloc::BufferPool;
use inf_foundation::CellId;
use inf_foundation::bounded::{Cap, CapCensus, CapFill};
use inf_foundation::time::{Nanos, VirtualClock};
use inf_log::fs::sim::{DeviceFault, SimDisk};
use inf_log::fs::{SegmentFile, SegmentFs};
use inf_runtime::{CellLoop, ExecutorLayout, LoopConfig, Reserved, TimerSet};

use crate::driver::SimDriver;
use crate::rng::Rng;

/// Ember's one loop timer per cell (ADR-0001 D8).
const WHEEL_TIMER: Cap = Cap::entries::<1>("ember-wheel", CapFill::Serving);
/// The most a slice costs in this scenario.
const MAX_COST: u32 = 8;
/// Iterations after which a run that has not finished is reported as stuck.
const ITERATION_LIMIT: u64 = 50_000;
const LOG_DIR: &str = "/ember";
const LOG_PATH: &str = "/ember/cell-0.log";

/// What one run should do.
#[derive(Copy, Clone, Debug, Default)]
pub struct SpikeOptions {
    /// Cut the power at a seeded iteration, instead of after the run finishes.
    pub crash: bool,
    /// Make one log write fail with `EIO` at a seeded iteration.
    pub write_fault: bool,
    /// The planted bug to run with.
    #[cfg(feature = "canary")]
    pub canary: Option<Canary>,
}

impl SpikeOptions {
    /// A run with no fault and no planted bug, cut short at a seeded iteration when `crash`
    /// is true.
    #[must_use]
    pub fn new(crash: bool) -> SpikeOptions {
        SpikeOptions {
            crash,
            write_fault: false,
            #[cfg(feature = "canary")]
            canary: None,
        }
    }
}

/// What one run found.
#[derive(Clone, Debug)]
pub struct SpikeReport {
    /// The seed that replays this run.
    pub seed: u64,
    /// Every broken check, in words. Empty means the run passed.
    pub violations: Vec<String>,
    /// A hash of everything observable: slices, acknowledgements and the surviving bytes.
    pub trace_hash: u64,
    /// Messages posted.
    pub posted: usize,
    /// Acknowledgements the client saw.
    pub acked: usize,
    /// Records recovery found after the power cut.
    pub recovered: usize,
    /// Loop iterations run.
    pub iterations: u64,
    /// The iteration the power was cut at, when it was cut before the run finished.
    pub crashed_at: Option<u64>,
    /// Whether the plane stopped after an injected write error.
    pub stopped_on_fault: bool,
    /// Bytes in the file after the power cut that recovery cut off as a torn tail.
    pub torn_bytes: u64,
    /// Slices run.
    pub slices: u64,
    /// Times the loop timer fired.
    pub loop_timer_fires: u64,
}

/// FNV-1a, so the trace hash needs no hasher with a random key.
struct Fnv(u64);

impl Fnv {
    fn new() -> Fnv {
        Fnv(0xCBF2_9CE4_8422_2325)
    }

    fn bytes(&mut self, bytes: &[u8]) {
        for &byte in bytes {
            self.0 ^= u64::from(byte);
            self.0 = self.0.wrapping_mul(0x0000_0100_0000_01B3);
        }
    }

    fn u64(&mut self, value: u64) {
        self.bytes(&value.to_le_bytes());
    }
}

/// Runs the scenario of `seed` and returns what it found. The same seed and options always
/// give the same report.
#[must_use]
pub fn run_spike(seed: u64, options: SpikeOptions) -> SpikeReport {
    let mut rng = Rng::new(seed);

    // The disk: one log file whose name is durable before the cell starts.
    let disk = SimDisk::new();
    let (dir, path) = (Path::new(LOG_DIR), Path::new(LOG_PATH));
    disk.create_dir_all(dir).expect("the simulated disk makes a directory");
    let log_file = disk.create_segment(path, 0).expect("the simulated disk makes a file");
    disk.sync_dir(dir).expect("the simulated disk syncs a directory");
    let log_fd = log_file.raw_fd().expect("a simulated file has a descriptor");

    // The cell: InfinityDB's loop, timers, executor and clock; Ember's driver and plane.
    let (census, serve_mark) = CapCensus::new(CellId(0));
    let mut timers = TimerSet::build(WHEEL_TIMER, &census).expect("the cell's timer set");
    let wheel_timer = match timers.reserve(0) {
        Reserved::Owner(owner) => owner,
        other => panic!("the one timer position is free before serving: {other:?}"),
    };
    let executor = ExecutorLayout::new(&census).build().expect("an executor with no task class");
    let clock = Rc::new(VirtualClock::new(Nanos::ZERO));
    let driver = SimDriver::new(disk.clone(), rng.next_u64(), rng.below(4));
    let mut cell = CellLoop::new(
        driver,
        Rc::clone(&clock),
        BufferPool::new(4, 1024),
        LoopConfig::default(),
        serve_mark,
        timers,
        executor,
    );
    let config = PlaneConfig {
        slice_units_per_iteration: 8 + rng.below(56) as u32,
        wheel_drains_per_iteration: 1 + rng.below(16) as u32,
        #[cfg(feature = "canary")]
        canary: options.canary,
    };
    let mut plane = EmberPlane::new(config, wheel_timer, log_fd);

    // The scenario. Every draw happens whatever the options are, so a seed names the same
    // aprocs and messages in every mode.
    let aprocs: Vec<Apid> = (0..1 + rng.below(16))
        .map(|counter| {
            let slot = rng.below(u64::from(SLOTS_PER_GROUP)) as u16;
            Apid::new(0, slot, 1, counter).expect("the scenario's apids are in range")
        })
        .collect();
    let to_post = 20 + rng.below(200) as usize;
    // A uniform draw under a random bound: most cuts land inside the run, early and late.
    let crash_bound = 1 + rng.below(250);
    let crash_point = 1 + rng.below(crash_bound);
    let crash_at = options.crash.then_some(crash_point);
    let fault_point = 1 + rng.below(60);
    let fault_at = options.write_fault.then_some(fault_point);
    let cut_seed = rng.next_u64();

    let mut next_id: BTreeMap<Apid, u64> = BTreeMap::new();
    let mut sleeps: BTreeMap<(Apid, u64), Nanos> = BTreeMap::new();
    let mut posted: BTreeSet<(Apid, u64)> = BTreeSet::new();
    let mut client_acks: Vec<Ack> = Vec::new();
    let mut violations: Vec<String> = Vec::new();
    let mut iterations: u64 = 0;
    let mut crashed_at = None;
    let mut acks_when_stopped: Option<usize> = None;

    loop {
        // Clients post a few messages on most iterations, until the scenario's total.
        if posted.len() < to_post && !rng.one_in(3) {
            for _ in 0..1 + rng.below(6) {
                if posted.len() == to_post {
                    break;
                }
                let apid = aprocs[rng.below(aprocs.len() as u64) as usize];
                let id = next_id.entry(apid).or_insert(0);
                *id += 1;
                let then_sleep = rng.one_in(4).then(|| Nanos::from_micros(200 + rng.below(50_000)));
                let message = Message {
                    id: *id,
                    cost: 1 + rng.below(u64::from(MAX_COST)) as u32,
                    then_sleep,
                };
                if let Some(sleep) = then_sleep {
                    sleeps.insert((apid, message.id), sleep);
                }
                posted.insert((apid, message.id));
                plane.post(apid, message);
            }
        }
        if fault_at == Some(iterations + 1) {
            disk.inject(path, DeviceFault::WriteEio, 1).expect("the log file exists");
        }

        if let Err(error) = cell.run_iteration(&mut plane) {
            violations.push(format!("the loop failed at iteration {iterations}: {error}"));
            break;
        }
        iterations += 1;
        client_acks.extend(plane.take_acks());
        clock.advance(Nanos::from_micros(50 + rng.below(4_000)));

        if plane.failed() {
            // Fail-stop: run on for a while and require that nothing more is acknowledged.
            match acks_when_stopped {
                None => acks_when_stopped = Some(client_acks.len()),
                Some(_) if iterations >= fault_point + 40 => break,
                Some(_) => {}
            }
        }
        if crash_at == Some(iterations) {
            crashed_at = Some(iterations);
            break;
        }
        if posted.len() == to_post && plane.quiescent() {
            break;
        }
        if iterations >= ITERATION_LIMIT {
            violations.push(format!("no progress: not quiescent after {iterations} iterations"));
            break;
        }
    }

    let stopped_on_fault = plane.failed() && disk.faults_fired() > 0;
    if plane.failed() && !stopped_on_fault {
        violations.push("the plane stopped: a seam did not behave as the mapping expects".into());
    }
    if let Some(at_stop) = acks_when_stopped
        && client_acks.len() != at_stop
    {
        violations.push(format!(
            "{} acknowledgements left after the plane stopped",
            client_acks.len() - at_stop
        ));
    }

    // The power cut. What no fsync covered is lost, torn or reordered. Then the log's
    // recovery reads what survived, as a restarted cell would.
    disk.power_cut(cut_seed);
    let image = disk.contents(path).unwrap_or_default();
    let recovery = devlog::recover(&image);
    let torn_bytes = image.len() as u64 - recovery.valid_bytes;
    let mut durable: BTreeMap<u64, (Apid, u64)> = BTreeMap::new();
    for batch in &recovery.batches {
        match decode_spike_records(&batch.bytes) {
            Ok(records) => {
                durable.extend(records.iter().map(|r| (r.seq, (r.apid, r.message))));
            }
            Err(torn) => violations.push(format!(
                "batch {} passed its checksum but does not decode at byte {}",
                batch.lsn, torn.at
            )),
        }
    }

    // Acked means durable, and acks leave in the order the turns ran.
    for ack in &client_acks {
        if durable.get(&ack.seq) != Some(&(ack.apid, ack.message)) {
            violations.push(format!(
                "acked but not durable: {} message {} (record {})",
                ack.apid, ack.message, ack.seq
            ));
        }
    }
    if !client_acks.windows(2).all(|pair| pair[0].seq < pair[1].seq) {
        violations.push("acknowledgements left out of order".into());
    }

    // Each message once: no duplicate ever, and when the run finished nothing is missing.
    let acked: BTreeSet<(Apid, u64)> = client_acks.iter().map(|a| (a.apid, a.message)).collect();
    if acked.len() != client_acks.len() {
        violations.push("a message was acknowledged more than once".into());
    }
    if !acked.is_subset(&posted) {
        violations.push("an acknowledgement names a message nobody posted".into());
    }
    let recovered: BTreeSet<(Apid, u64)> = durable.values().copied().collect();
    if recovered.len() != durable.len() {
        violations.push("a message has two records in the recovered log".into());
    }
    let finished = crashed_at.is_none() && !plane.failed();
    if finished && violations.is_empty() {
        if acked != posted {
            violations.push(format!(
                "the run finished with {} of {} messages acknowledged",
                acked.len(),
                posted.len()
            ));
        }
        if recovered != posted {
            violations.push(format!(
                "the run finished and recovery found {} of {} messages",
                recovered.len(),
                posted.len()
            ));
        }
    }

    // Sleepers wake on time: after a turn that sleeps, the aproc's next slice is not early.
    let mut wake_at: BTreeMap<Apid, Nanos> = BTreeMap::new();
    for slice in plane.trace() {
        if let Some(&not_before) = wake_at.get(&slice.apid)
            && slice.at < not_before
        {
            violations.push(format!(
                "{} ran at {} ns, before its sleep ended at {} ns",
                slice.apid, slice.at.0, not_before.0
            ));
        }
        match sleeps.get(&(slice.apid, slice.message)) {
            Some(&sleep) => wake_at.insert(slice.apid, slice.at.saturating_add(sleep)),
            None => wake_at.remove(&slice.apid),
        };
    }

    // Bounded iterations: the budget, plus at most the part of one slice that passes it.
    let stats = plane.stats();
    let bound = config.slice_units_per_iteration + MAX_COST - 1;
    if stats.max_units_in_iteration > bound {
        violations.push(format!(
            "an iteration ran {} work units, above its bound of {bound}",
            stats.max_units_in_iteration
        ));
    }

    let mut hash = Fnv::new();
    for slice in plane.trace() {
        hash.bytes(&slice.apid.to_bytes());
        hash.u64(slice.message);
        hash.u64(slice.seq);
        hash.u64(slice.at.0);
        hash.u64(slice.iteration);
    }
    for ack in &client_acks {
        hash.u64(ack.seq);
        hash.bytes(&ack.apid.to_bytes());
        hash.u64(ack.message);
    }
    hash.bytes(&image);
    hash.u64(iterations);

    drop(log_file);
    SpikeReport {
        seed,
        violations,
        trace_hash: hash.0,
        posted: posted.len(),
        acked: client_acks.len(),
        recovered: durable.len(),
        iterations,
        crashed_at,
        stopped_on_fault,
        torn_bytes,
        slices: stats.slices,
        loop_timer_fires: stats.loop_timer_fires,
    }
}
