//! A whole kernel under faults (phase M0.5, first part).
//!
//! One seed makes one world: clients that create aprocs and post messages, a fake model
//! provider, fake tools, a disk that loses power, and a kernel that restarts from its log.
//! The kernel runs on InfinityDB's real loop, through [`KernelPlane`].
//!
//! The checks stand outside the kernel. They see what a client sees, what the fake provider
//! and the fake tools receive, and the bytes on the disk that an fsync has covered, which
//! they decode with `ember-types` alone:
//!
//! | Oracle | What it requires | Observed at |
//! |---|---|---|
//! | O1 | Whatever a client was told is durable: a `201`, a `202`, a committed turn | The moment the client is told |
//! | O4 | No effect is sent without a durable `Intent`, nor sent again without a durable `EffectAttempt`. An irreversible effect is sent once | The fake tool, when the call arrives |
//! | O6 | An aproc and its children are never billed more tokens than its budget | The fake provider's bills |
//! | O7 | The state recovery rebuilds from the log equals the state the kernel held | Every power cut that finds nothing in flight, and the end |
//! | O10 | Each accepted message is consumed by one turn, or dead-lettered. A turn's input is exactly the messages its cursor advance covers | The log at the end |
//! | O13 | After the faults stop, every accepted message reaches a turn, a dead letter or a held aproc, and the world comes to rest | The end, with a bound on iterations |

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::rc::Rc;

use ember_kernel::cell::{CellLimits, KernelPlane};
use ember_kernel::devlog::{self, DevLog};
#[cfg(feature = "canary")]
use ember_kernel::kernel::Planted;
use ember_kernel::kernel::{
    Aproc, Call, Completion, CreateRequest, Created, Incoming, Kernel, KernelConfig, LoggedBatch,
    ModelOutcome, Outbound, Posted, ToolOutcome,
};
use ember_kernel::park::{ParkStore, Taken};
use ember_types::keys;
use ember_types::{
    Apid, AprocState, EffectClass, FailReason, Hash16, Lsn, MsgSource, Payload, ResultStatus,
    SchedClass, StopReason, Text, Usage,
};
use inf_alloc::BufferPool;
use inf_foundation::CellId;
use inf_foundation::bounded::{Cap, CapCensus, CapFill};
use inf_foundation::time::{Nanos, VirtualClock};
use inf_log::fs::sim::SimDisk;
use inf_log::fs::{SegmentFile, SegmentFs};
use inf_runtime::{CellLoop, ExecutorLayout, LoopConfig, Reserved, TimerSet};

use crate::driver::SimDriver;
use crate::rng::Rng;
use crate::walker::{self, Walk};

const WHEEL_TIMER: Cap = Cap::entries::<1>("ember-wheel", CapFill::Serving);
const LOG_DIR: &str = "/ember";
const LOG_PATH: &str = "/ember/cell-0.log";
const TENANT: u32 = 7;
/// Iterations after which a world that has not come to rest is reported as stalled.
const ITERATION_LIMIT: u64 = 60_000;

/// What one world should do.
#[derive(Copy, Clone, Debug, Default)]
pub struct WorldOptions {
    /// Cut the power up to three times while clients are active, and restart each time.
    pub crashes: bool,
    /// The planted bug to run with.
    #[cfg(feature = "canary")]
    pub canary: Option<Planted>,
}

impl WorldOptions {
    /// A world with or without power cuts, and no planted bug.
    #[must_use]
    pub fn new(crashes: bool) -> WorldOptions {
        WorldOptions {
            crashes,
            #[cfg(feature = "canary")]
            canary: None,
        }
    }
}

/// What one world found.
#[derive(Clone, Debug, Default)]
pub struct WorldReport {
    /// The seed that replays this world.
    pub seed: u64,
    /// Every broken check, in words, each starting with its oracle's name.
    pub violations: Vec<String>,
    /// A hash of everything observable.
    pub trace_hash: u64,
    /// Loop iterations run, over all boots.
    pub iterations: u64,
    /// Power cuts that happened while clients were active.
    pub restarts: u32,
    /// Aprocs the log holds at the end, children included.
    pub aprocs: usize,
    /// Messages a client was told were accepted.
    pub accepted: usize,
    /// Turns in the log at the end.
    pub turns: usize,
    /// Model calls the fake provider received.
    pub model_calls: u64,
    /// Effects the fake tools received.
    pub tool_sends: u64,
    /// Effects sent again after a restart.
    pub resends: u64,
    /// Aprocs held at the end.
    pub held: usize,
    /// Dead letters in the log at the end.
    pub dead_letters: usize,
    /// Answers the kernel dropped at a gate.
    pub gate_drops: u64,
    /// Aprocs parked, over all boots.
    pub parks: u64,
    /// Parked aprocs whose record had to be read from the simulated disk.
    pub cold_reads: u64,
    /// Times a client was told that its message waits for a record to be read.
    pub arrivals_held: u64,
    /// Comparisons of a kernel with the walker's reading of the log (O7).
    pub walks: u64,
    /// Power cuts that found nothing in flight, where O7 compared the two states.
    pub quiet_cuts: u32,
}

/// What the durable part of the log says, read from outside the kernel.
#[derive(Default)]
struct Observed {
    /// How many bytes of the file have been read, and the last batch read.
    offset: usize,
    last_lsn: Lsn,
    parents: BTreeMap<Apid, Option<Apid>>,
    /// Each message: its position, its tokens, and whether a client could have sent it.
    msgs: BTreeMap<(Apid, Hash16), (u64, u32)>,
    by_aseq: BTreeMap<Apid, BTreeMap<u64, u32>>,
    attempts: BTreeMap<(Apid, u64), u32>,
    /// Each turn: its position, its attempt, and its cursor.
    turns: BTreeMap<Apid, Vec<(u64, u64, u64)>>,
    dead: BTreeSet<(Apid, Hash16)>,
    intents: BTreeMap<Hash16, EffectClass>,
    resends: BTreeSet<(Hash16, u16)>,
    held: BTreeSet<Apid>,
    exited: BTreeSet<Apid>,
    /// Each notice of a child's exit: the parent, then the child.
    child_notices: BTreeSet<(Apid, Apid)>,
    /// How many aprocs each client key created, and how many `Msg` and `DeadLetter`
    /// records each message id has.
    created_by_key: BTreeMap<Hash16, u32>,
    msg_copies: BTreeMap<(Apid, Hash16), u32>,
    dead_copies: BTreeMap<(Apid, Hash16), u32>,
    broken: Option<String>,
}

impl Observed {
    /// Reads the durable bytes that were not read yet.
    fn follow(&mut self, image: &[u8], durable_len: usize, config: &KernelConfig) {
        let end = durable_len.min(image.len());
        if end <= self.offset || self.broken.is_some() {
            return;
        }
        let recovery = devlog::recover_after(&image[self.offset..end], self.last_lsn);
        self.offset += recovery.valid_bytes as usize;
        self.last_lsn = recovery.last_lsn;
        for batch in &recovery.batches {
            if let Err(error) = self.read_batch(batch, config) {
                self.broken = Some(format!("batch {} does not decode: {error}", batch.lsn));
                return;
            }
        }
    }

    fn read_batch(
        &mut self,
        batch: &devlog::RecoveredBatch,
        config: &KernelConfig,
    ) -> Result<(), ember_types::DecodeError> {
        for record in walker::records(batch, &config.generation_key)? {
            let payload = record.payload;
            let Some(head) = payload.head() else { continue };
            let (apid, aseq) = (head.apid, head.aseq);
            match &payload {
                Payload::Create(create) => {
                    self.parents.insert(apid, create.parent);
                    if create.parent.is_none() {
                        *self.created_by_key.entry(create.key).or_insert(0) += 1;
                    }
                }
                Payload::Msg(msg) => {
                    self.msgs.insert((apid, msg.msg_id), (aseq, msg.tokens));
                    self.by_aseq.entry(apid).or_default().insert(aseq, msg.tokens);
                    *self.msg_copies.entry((apid, msg.msg_id)).or_insert(0) += 1;
                    if let (MsgSource::Child, Some(child)) = (msg.source, msg.sender) {
                        self.child_notices.insert((apid, child));
                    }
                }
                Payload::Attempt(attempt) => {
                    self.attempts.insert((apid, aseq), attempt.est_input_tokens);
                }
                Payload::Turn(turn) => {
                    let turns = self.turns.entry(apid).or_default();
                    turns.push((aseq, turn.attempt_aseq, turn.mailbox_upto));
                }
                Payload::DeadLetter(dead) => {
                    self.dead.insert((apid, dead.msg_id));
                    *self.dead_copies.entry((apid, dead.msg_id)).or_insert(0) += 1;
                }
                Payload::Intent(intent) => {
                    self.intents.insert(intent.key, intent.class);
                }
                Payload::EffectAttempt(again) => {
                    self.resends.insert((again.key, again.attempt));
                }
                Payload::State(state) => match state.to {
                    AprocState::Held => {
                        self.held.insert(apid);
                    }
                    AprocState::Exited => {
                        self.held.remove(&apid);
                        self.exited.insert(apid);
                    }
                    _ => {
                        self.held.remove(&apid);
                    }
                },
                _ => {}
            }
        }
        Ok(())
    }

    /// The root of an aproc's family: budgets are given down from it.
    fn root(&self, mut apid: Apid) -> Apid {
        while let Some(Some(parent)) = self.parents.get(&apid) {
            apid = *parent;
        }
        apid
    }
}

struct Root {
    key: Vec<u8>,
    budget: u64,
    apid: Option<Apid>,
}

struct Post {
    apid: Apid,
    id: Vec<u8>,
    body: Vec<u8>,
    tokens: u32,
    /// Whether the client got an answer: accepted, a duplicate of an accepted one, or gone.
    answered: bool,
    accepted: bool,
}

struct ModelInFlight {
    due: u64,
    apid: Apid,
    attempt_aseq: u64,
    boot: u64,
    outcome: ModelOutcome,
}

struct ToolInFlight {
    due: u64,
    apid: Apid,
    key: Hash16,
    outcome: ToolOutcome,
}

struct ColdInFlight {
    due: u64,
    apid: Apid,
}

/// The records of the parked aprocs, as a store that moves some of them to disk.
#[derive(Debug)]
struct Shelf {
    rng: Rng,
    ram: BTreeMap<Apid, Vec<u8>>,
    cold: BTreeMap<Apid, Vec<u8>>,
}

/// The kernel's handle on the shelf. The world keeps another, to serve the cold reads.
#[derive(Debug)]
struct SimPark(Rc<RefCell<Shelf>>);

impl ParkStore for SimPark {
    fn put(&mut self, apid: Apid, record: Vec<u8>) {
        let mut shelf = self.0.borrow_mut();
        // Half of the records are on disk by the time they are wanted again.
        if shelf.rng.one_in(2) {
            shelf.cold.insert(apid, record);
        } else {
            shelf.ram.insert(apid, record);
        }
    }

    fn take(&mut self, apid: Apid) -> Taken {
        let mut shelf = self.0.borrow_mut();
        match shelf.ram.remove(&apid) {
            Some(record) => Taken::Ram(record),
            None if shelf.cold.contains_key(&apid) => Taken::Cold,
            None => Taken::Missing,
        }
    }

    fn peek(&self, apid: Apid) -> Option<Vec<u8>> {
        let shelf = self.0.borrow();
        shelf.ram.get(&apid).or_else(|| shelf.cold.get(&apid)).cloned()
    }
}

/// FNV-1a, so the trace hash needs no hasher with a random key.
struct Fnv(u64);

impl Fnv {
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

/// Everything that outlives a power cut: the disk, the clients, the provider and the tools.
struct World {
    rng: Rng,
    #[cfg(feature = "canary")]
    canary: Option<Planted>,
    disk: SimDisk,
    clock: Rc<VirtualClock>,
    now: u64,
    roots: Vec<Root>,
    posts: Vec<Post>,
    to_post: usize,
    models: Vec<ModelInFlight>,
    tools: Vec<ToolInFlight>,
    colds: Vec<ColdInFlight>,
    shelf: Rc<RefCell<Shelf>>,
    /// How many aprocs the cell keeps in memory, and how long one must be idle to be parked.
    hot_aprocs: usize,
    park_after: u64,
    billed: BTreeMap<Apid, u64>,
    sends_seen: BTreeMap<Hash16, u32>,
    observed: Observed,
    hash: Fnv,
    report: WorldReport,
}

type Cell = CellLoop<SimDriver, Rc<VirtualClock>>;

impl World {
    fn config(&self, boot: u64) -> KernelConfig {
        #[allow(unused_mut, reason = "the canary build sets a field")]
        let mut config = KernelConfig::dev(boot);
        config.hot_aprocs = self.hot_aprocs;
        config.park_after = self.park_after;
        #[cfg(feature = "canary")]
        {
            config.canary = self.canary;
        }
        config
    }

    /// Records a broken check. Each check keeps its first five, so one that fails on every
    /// iteration cannot hide another.
    fn violation(&mut self, text: String) {
        let check = text.split(':').next().unwrap_or_default();
        let kept = self.report.violations.iter().filter(|kept| kept.starts_with(check)).count();
        if kept < 5 {
            self.report.violations.push(text);
        }
    }

    /// Reads the part of the log an fsync has covered, as a power cut would leave it.
    fn observe(&mut self, cell: &Cell, boot: u64) {
        let image = self.disk.contents(Path::new(LOG_PATH)).unwrap_or_default();
        let config = self.config(boot);
        self.observed.follow(&image, cell.driver().synced_len() as usize, &config);
        if let Some(broken) = self.observed.broken.take() {
            self.violation(format!("O1: the durable log is unreadable: {broken}"));
        }
    }

    /// Starts the cell: a fresh kernel on an empty file, or one recovered from the log.
    fn boot(&mut self, boot: u64) -> Result<(Cell, KernelPlane, Box<dyn SegmentFile>), String> {
        let (dir, path) = (Path::new(LOG_DIR), Path::new(LOG_PATH));
        let image = self.disk.contents(path);
        let file: Box<dyn SegmentFile> = match image {
            None => {
                self.disk.create_dir_all(dir).map_err(|e| e.to_string())?;
                let file = self.disk.create_segment(path, 0).map_err(|e| e.to_string())?;
                self.disk.sync_dir(dir).map_err(|e| e.to_string())?;
                Box::new(file)
            }
            Some(_) => Box::new(self.disk.open_write(path).map_err(|e| e.to_string())?),
        };
        let fd = file.raw_fd().ok_or("a simulated file has a descriptor")?;
        let image = image.unwrap_or_default();
        let recovery = devlog::recover(&image);
        let batches = recovery.batches.iter().map(|batch| LoggedBatch {
            shard: batch.shard,
            owner_epoch: batch.owner_epoch,
            boot: batch.boot,
            bytes: &batch.bytes,
        });
        // Parked records are a projection of the log: a restart starts with none.
        self.shelf = Rc::new(RefCell::new(Shelf {
            rng: Rng::new(self.rng.next_u64()),
            ram: BTreeMap::new(),
            cold: BTreeMap::new(),
        }));
        self.colds.clear();
        let kernel = Kernel::recover(self.config(boot), batches, Nanos(self.now))
            .map_err(|error| format!("recovery refused the log: {error:?}"))?
            .with_park(Box::new(SimPark(Rc::clone(&self.shelf))));
        let log = DevLog::resume(fd, recovery.valid_bytes, recovery.last_lsn).with_boot(boot);

        let (census, serve_mark) = CapCensus::new(CellId(0));
        let mut timers = TimerSet::build(WHEEL_TIMER, &census).map_err(|e| format!("{e:?}"))?;
        let Reserved::Owner(wheel_timer) = timers.reserve(0) else {
            return Err("the one timer position is taken".into());
        };
        let executor = ExecutorLayout::new(&census).build().map_err(|e| format!("{e:?}"))?;
        let driver = SimDriver::new(self.disk.clone(), self.rng.next_u64(), self.rng.below(4))
            .resumed_at(recovery.valid_bytes);
        let cell = CellLoop::new(
            driver,
            Rc::clone(&self.clock),
            BufferPool::new(4, 1024),
            LoopConfig::default(),
            serve_mark,
            timers,
            executor,
        );
        let limits = CellLimits {
            slices_per_iteration: 1 + self.rng.below(24) as u32,
            timers_per_iteration: 1 + self.rng.below(16) as u32,
            park_scan_per_iteration: 1 + self.rng.below(8) as u32,
        };
        // What recovery read is durable: the observer starts again from the file.
        self.observed = Observed::default();
        Ok((cell, KernelPlane::new(kernel, log, wheel_timer, limits), file))
    }

    /// Clients create aprocs and post messages. After a restart they send again whatever
    /// got no answer, with the same key.
    fn clients_act(&mut self, plane: &mut KernelPlane) {
        let now = Nanos(self.now);
        for index in 0..self.roots.len() {
            if self.roots[index].apid.is_some() {
                continue;
            }
            let request = CreateRequest {
                tenant: TENANT,
                key: keys::idempotency_hash(&self.roots[index].key),
                body_hash: keys::body_hash(b"create"),
                agent: Text::default(),
                agent_version: 1,
                class: SchedClass::ALL[index % 3],
                budget_tokens: self.roots[index].budget,
            };
            match plane.kernel_mut().create(now, request) {
                // Known only when the `201` arrives.
                Created::New(_) | Created::Committing => {}
                Created::Existing(apid) => self.roots[index].apid = Some(apid),
                Created::Mismatch | Created::Exhausted => {
                    self.violation("O1: a create with its own key was refused".into());
                }
            }
        }
        // Send again what got no answer. A repeat of a message that is already there is
        // answered at once.
        for index in 0..self.posts.len() {
            if !self.posts[index].answered {
                self.send(plane, index);
            }
        }
        let known: Vec<Apid> = self.roots.iter().filter_map(|root| root.apid).collect();
        if known.is_empty() || self.posts.len() >= self.to_post || !self.rng.one_in(3) {
            return;
        }
        for _ in 0..1 + self.rng.below(3) {
            if self.posts.len() >= self.to_post {
                break;
            }
            // Mostly the aprocs the client created, sometimes one of their children.
            let children: Vec<Apid> =
                plane.kernel().snapshot().iter().map(|aproc| aproc.apid).collect();
            let apid = if self.rng.one_in(5) && !children.is_empty() {
                children[self.rng.below(children.len() as u64) as usize]
            } else {
                known[self.rng.below(known.len() as u64) as usize]
            };
            let number = self.posts.len() as u64;
            let body: Vec<u8> = if self.rng.one_in(12) {
                vec![b'x'; 5_000 + self.rng.below(4_000) as usize]
            } else {
                format!("message {number}").into_bytes()
            };
            let tokens = 40 + self.rng.below(2_500) as u32;
            let id = format!("post-{number}").into_bytes();
            self.posts.push(Post { apid, id, body, tokens, answered: false, accepted: false });
            self.send(plane, self.posts.len() - 1);
        }
    }

    fn send(&mut self, plane: &mut KernelPlane, index: usize) {
        let post = &self.posts[index];
        let message = Incoming {
            msg_id: keys::idempotency_hash(&post.id),
            source: MsgSource::Client,
            sender: None,
            tokens: post.tokens,
            body: post.body.clone(),
        };
        match plane.kernel_mut().post(Nanos(self.now), post.apid, message) {
            // Answered when the `202` or the `410` arrives.
            Posted::Accepted { .. } | Posted::DeadLettered | Posted::Committing => {}
            // The dead letter survived a power cut that the `410` did not. It is durable,
            // so the client may be told now.
            Posted::Gone => self.posts[index].answered = true,
            // The aproc's record is on its way from disk. The answer follows, or the
            // client sends again.
            Posted::Waking => self.report.arrivals_held += 1,
            Posted::Duplicate { .. } => {
                // The first copy survived a power cut, so the client may be told again.
                self.posts[index].answered = true;
                self.posts[index].accepted = true;
            }
            Posted::Unknown => self.posts[index].answered = true,
            Posted::Mismatch => {
                self.violation("O10: a repeat with the same body was refused".into())
            }
        }
    }

    /// Hands the kernel the answers that are due.
    fn deliver(&mut self, plane: &mut KernelPlane) {
        let now = self.now;
        let (due, later): (Vec<ModelInFlight>, Vec<ModelInFlight>) =
            std::mem::take(&mut self.models).into_iter().partition(|call| call.due <= now);
        self.models = later;
        for call in due {
            plane.kernel_mut().model_done(
                Nanos(now),
                call.apid,
                call.attempt_aseq,
                call.boot,
                call.outcome,
            );
        }
        let (due, later): (Vec<ToolInFlight>, Vec<ToolInFlight>) =
            std::mem::take(&mut self.tools).into_iter().partition(|send| send.due <= now);
        self.tools = later;
        for send in due {
            plane.kernel_mut().tool_done(Nanos(now), send.apid, send.key, send.outcome);
        }
        let (due, later): (Vec<ColdInFlight>, Vec<ColdInFlight>) =
            std::mem::take(&mut self.colds).into_iter().partition(|read| read.due <= now);
        self.colds = later;
        for read in due {
            let record = self.shelf.borrow_mut().cold.remove(&read.apid);
            match record {
                Some(record) => plane.kernel_mut().hydrated(Nanos(now), read.apid, &record),
                None => self.violation(format!("O7: the record of {} is not on disk", read.apid)),
            }
        }
    }

    /// The fake provider: decides the answer when the call arrives, and bills it then.
    fn model_call(
        &mut self,
        apid: Apid,
        attempt_aseq: u64,
        boot: u64,
        input: u32,
        max_output: u32,
        is_root: bool,
    ) {
        self.report.model_calls += 1;
        let due = self.now + 1_000_000 + self.rng.below(30_000_000);
        let outcome = if self.rng.one_in(8) {
            let reason = [
                FailReason::RateLimited,
                FailReason::ProviderError,
                FailReason::Stalled,
                FailReason::Truncated,
            ][self.rng.below(4) as usize];
            // A truncated stream was billed for what it sent. The others cost nothing.
            let usage = (reason == FailReason::Truncated).then(|| Usage {
                input,
                output: 1 + self.rng.below(u64::from(max_output)) as u32,
                cache_read: 0,
                cache_write: 0,
            });
            ModelOutcome::Failed { reason, status: 0, usage }
        } else {
            let mut calls = Vec::new();
            match self.rng.below(100) {
                0..55 => {}
                55..75 => calls.push(self.tool_call()),
                75..82 => {
                    calls.push(self.tool_call());
                    calls.push(self.tool_call());
                }
                82..90 => {
                    calls.push(Call::Sleep { nanos: 1_000_000 + self.rng.below(200_000_000) })
                }
                90..96 if is_root => {
                    calls.push(Call::Spawn { budget_tokens: 2_000 + self.rng.below(8_000) });
                }
                90..100 if !is_root => calls.push(Call::Exit),
                _ => {}
            }
            let output_len =
                if self.rng.one_in(15) { 6_000 } else { 20 + self.rng.below(400) as usize };
            ModelOutcome::Completed(Completion {
                model: Text::default(),
                usage: Usage {
                    input,
                    output: 1 + self.rng.below(u64::from(max_output)) as u32,
                    cache_read: 0,
                    cache_write: 0,
                },
                stop: if calls.is_empty() { StopReason::EndTurn } else { StopReason::ToolUse },
                output: vec![b'o'; output_len],
                calls,
                duration_ms: 1,
            })
        };
        let bill = match &outcome {
            ModelOutcome::Completed(completion) => {
                u64::from(completion.usage.input) + u64::from(completion.usage.output)
            }
            ModelOutcome::Failed { usage: Some(usage), .. } => {
                u64::from(usage.input) + u64::from(usage.output)
            }
            ModelOutcome::Failed { usage: None, .. } => 0,
        };
        *self.billed.entry(apid).or_insert(0) += bill;
        self.models.push(ModelInFlight { due, apid, attempt_aseq, boot, outcome });
    }

    fn tool_call(&mut self) -> Call {
        let (tool, class) = match self.rng.below(100) {
            0..40 => ("search", EffectClass::Pure),
            40..85 => ("crm.update", EffectClass::Idempotent),
            _ => ("email.send", EffectClass::Irreversible),
        };
        let args = format!("{{\"n\":{}}}", self.rng.below(1_000_000)).into_bytes();
        Call::Tool { tool: tool.to_owned(), class, args }
    }

    /// A fake tool: checks the call against the durable log when it arrives (O4).
    fn tool_send(&mut self, apid: Apid, key: Hash16, class: EffectClass, send: u16) {
        self.report.tool_sends += 1;
        if send > 1 {
            self.report.resends += 1;
        }
        let seen = self.sends_seen.entry(key).or_insert(0);
        *seen += 1;
        let times = *seen;
        if !self.observed.intents.contains_key(&key) {
            self.violation(format!("O4: {apid} sent an effect with no durable intent"));
        }
        if send > 1 && !self.observed.resends.contains(&(key, send)) {
            self.violation(format!(
                "O4: {apid} sent an effect again with no durable EffectAttempt"
            ));
        }
        if times > 1 && matches!(class, EffectClass::Irreversible | EffectClass::Unknown) {
            self.violation(format!("O4: {apid} sent an irreversible effect {times} times"));
        }
        let due = self.now + 500_000 + self.rng.below(20_000_000);
        let status = if self.rng.one_in(10) { ResultStatus::ToolError } else { ResultStatus::Ok };
        let outcome = ToolOutcome {
            status,
            code: 200,
            output: vec![b'r'; 10 + self.rng.below(200) as usize],
        };
        self.tools.push(ToolInFlight { due, apid, key, outcome });
    }

    /// Adds one item that left the kernel to the trace. The trace holds every item, in the
    /// order the kernel released it, so two runs of a seed that differ anywhere differ here.
    fn trace(&mut self, outbound: &Outbound) {
        match outbound {
            Outbound::Created { apid, key } => {
                self.hash.u64(1);
                self.hash.bytes(&apid.to_bytes());
                self.hash.bytes(key);
            }
            Outbound::Accepted { apid, msg_id, aseq } => {
                self.hash.u64(2);
                self.hash.bytes(&apid.to_bytes());
                self.hash.bytes(msg_id);
                self.hash.u64(*aseq);
            }
            Outbound::Gone { apid, msg_id } => {
                self.hash.u64(3);
                self.hash.bytes(&apid.to_bytes());
                self.hash.bytes(msg_id);
            }
            Outbound::ModelCall {
                apid,
                attempt_aseq,
                boot,
                attempt,
                input_tokens,
                max_output_tokens,
            } => {
                self.hash.u64(4);
                self.hash.bytes(&apid.to_bytes());
                for value in [
                    *attempt_aseq,
                    *boot,
                    u64::from(*attempt),
                    u64::from(*input_tokens),
                    u64::from(*max_output_tokens),
                ] {
                    self.hash.u64(value);
                }
            }
            Outbound::ToolSend { apid, key, tool, class, args, send } => {
                self.hash.u64(5);
                self.hash.bytes(&apid.to_bytes());
                self.hash.bytes(key);
                self.hash.bytes(tool.as_bytes());
                self.hash.u64(u64::from(class.code()));
                self.hash.bytes(args);
                self.hash.u64(u64::from(*send));
            }
            Outbound::TurnCommitted { apid, aseq } => {
                self.hash.u64(6);
                self.hash.bytes(&apid.to_bytes());
                self.hash.u64(*aseq);
            }
            Outbound::StateChanged { apid, to, reason } => {
                self.hash.u64(7);
                self.hash.bytes(&apid.to_bytes());
                self.hash.u64(u64::from(to.code()));
                self.hash.u64(u64::from(reason.code()));
            }
            Outbound::ColdRead { apid } => {
                self.hash.u64(8);
                self.hash.bytes(&apid.to_bytes());
            }
        }
    }

    /// O7 with the independent walker: the state the log defines, against a kernel's.
    fn compare(&mut self, when: &str, walk: &Walk, kernel: &[Aproc]) {
        self.report.walks += 1;
        for rule in walk.broken.iter().take(3) {
            self.violation(format!("O7: {when}, the log breaks a rule: {rule}"));
        }
        for difference in walk.differences(kernel.iter(), 3) {
            self.violation(format!("O7: {when}, {difference}"));
        }
    }

    /// Takes what the kernel released, and checks each item against the durable log.
    fn receive(&mut self, cell: &Cell, plane: &mut KernelPlane, boot: u64) {
        let released = plane.take_outbound();
        if released.is_empty() {
            return;
        }
        self.observe(cell, boot);
        self.hash.u64(self.report.iterations);
        for outbound in released {
            self.trace(&outbound);
            match outbound {
                Outbound::Created { apid, key } => {
                    if !self.observed.parents.contains_key(&apid) {
                        self.violation(format!(
                            "O1: {apid} was acknowledged before it was durable"
                        ));
                    }
                    for root in &mut self.roots {
                        if keys::idempotency_hash(&root.key) == key {
                            root.apid = Some(apid);
                        }
                    }
                }
                Outbound::Accepted { apid, msg_id, aseq } => {
                    if self.observed.msgs.get(&(apid, msg_id)).map(|(at, _)| *at) != Some(aseq) {
                        self.violation(format!(
                            "O1: a message to {apid} was acknowledged before it was durable"
                        ));
                    }
                    for post in &mut self.posts {
                        if post.apid == apid && keys::idempotency_hash(&post.id) == msg_id {
                            post.answered = true;
                            post.accepted = true;
                        }
                    }
                }
                Outbound::Gone { apid, msg_id } => {
                    if !self.observed.dead.contains(&(apid, msg_id)) {
                        self.violation(format!(
                            "O1: a dead letter of {apid} was reported before it was durable"
                        ));
                    }
                    for post in &mut self.posts {
                        if post.apid == apid && keys::idempotency_hash(&post.id) == msg_id {
                            post.answered = true;
                        }
                    }
                }
                Outbound::TurnCommitted { apid, aseq } => {
                    let durable = self
                        .observed
                        .turns
                        .get(&apid)
                        .is_some_and(|turns| turns.iter().any(|t| t.0 == aseq));
                    if !durable {
                        self.violation(format!(
                            "O1: a turn of {apid} was shown before it was durable"
                        ));
                    }
                }
                Outbound::ModelCall {
                    apid,
                    attempt_aseq,
                    boot,
                    input_tokens,
                    max_output_tokens,
                    ..
                } => {
                    if !self.observed.attempts.contains_key(&(apid, attempt_aseq)) {
                        self.violation(format!(
                            "O6: a model call of {apid} started with no durable attempt"
                        ));
                    }
                    let is_root = self.observed.parents.get(&apid) == Some(&None);
                    self.model_call(
                        apid,
                        attempt_aseq,
                        boot,
                        input_tokens,
                        max_output_tokens,
                        is_root,
                    );
                }
                Outbound::ToolSend { apid, key, class, send, .. } => {
                    self.tool_send(apid, key, class, send)
                }
                Outbound::StateChanged { .. } => {}
                Outbound::ColdRead { apid } => {
                    // A read from the simulated disk: tens of microseconds to milliseconds.
                    let due = self.now + 20_000 + self.rng.below(6_000_000);
                    self.colds.push(ColdInFlight { due, apid });
                    self.report.cold_reads += 1;
                }
            }
        }
    }

    /// Whether the clients are done and nothing is on its way.
    fn at_rest(&self, plane: &KernelPlane) -> bool {
        self.posts.len() >= self.to_post
            && self.posts.iter().all(|post| post.answered)
            && self.roots.iter().all(|root| root.apid.is_some())
            && self.models.is_empty()
            && self.tools.is_empty()
            && self.colds.is_empty()
            && plane.settled()
            && plane.kernel().next_deadline().is_none()
    }

    /// The checks on the whole log, once the world is at rest and the power is cut.
    fn check_the_end(&mut self, live_hash: u64, live: &[Aproc]) {
        let image = self.disk.contents(Path::new(LOG_PATH)).unwrap_or_default();
        let config = self.config(u64::MAX);
        let recovery = devlog::recover(&image);
        let batches = || {
            recovery.batches.iter().map(|batch| LoggedBatch {
                shard: batch.shard,
                owner_epoch: batch.owner_epoch,
                boot: batch.boot,
                bytes: &batch.bytes,
            })
        };
        // O7: the state the log defines is the state the kernel held.
        match Kernel::replay(config.clone(), batches()) {
            Ok(replayed) if replayed.state_hash() == live_hash => {}
            Ok(_) => self.violation(
                "O7: the kernel's state at rest is not the state its log defines".into(),
            ),
            Err(error) => self.violation(format!("O7: the log does not replay: {error:?}")),
        }
        match Walk::of(&recovery.batches, &config.generation_key) {
            Ok(walk) => self.compare("at rest", &walk, live),
            Err(error) => self.violation(format!("O7: the log at rest does not decode: {error}")),
        }
        let mut log = Observed::default();
        log.follow(&image, image.len(), &config);
        if let Some(broken) = log.broken.take() {
            self.violation(format!("O1: the log at rest is unreadable: {broken}"));
        }
        // O1 once more: what clients were told survived the last power cut.
        for index in 0..self.posts.len() {
            let post = &self.posts[index];
            let id = keys::idempotency_hash(&post.id);
            if post.accepted && !log.msgs.contains_key(&(post.apid, id)) {
                let text = format!("O1: an accepted message to {} is not in the log", post.apid);
                self.violation(text);
            }
        }
        // O10: cursors only advance, and a turn's input is the messages its advance covers.
        let mut violations = Vec::new();
        for (apid, turns) in &log.turns {
            let mut cursor = 0;
            for &(aseq, attempt_aseq, upto) in turns {
                if upto <= cursor {
                    violations.push(format!(
                        "O10: turn {aseq} of {apid} did not advance the mailbox cursor"
                    ));
                }
                let covered: u64 = log
                    .by_aseq
                    .get(apid)
                    .map(|msgs| {
                        msgs.range(cursor + 1..=upto).map(|(_, tokens)| u64::from(*tokens)).sum()
                    })
                    .unwrap_or(0);
                let input = log.attempts.get(&(*apid, attempt_aseq)).copied().map(u64::from);
                if input != Some(covered.min(u64::from(u32::MAX))) {
                    violations.push(format!(
                        "O10: turn {aseq} of {apid} consumed messages worth {covered} tokens, but its call was given {input:?}"
                    ));
                }
                cursor = upto.max(cursor);
            }
        }
        // O10 and O13: the fate of every accepted message.
        for post in self.posts.iter().filter(|post| post.accepted) {
            let id = keys::idempotency_hash(&post.id);
            let Some(&(aseq, _)) = log.msgs.get(&(post.apid, id)) else { continue };
            let cursor =
                log.turns.get(&post.apid).and_then(|turns| turns.last()).map_or(0, |turn| turn.2);
            let consumed = aseq <= cursor;
            let dead = log.dead.contains(&(post.apid, id));
            if consumed && dead {
                violations.push(format!(
                    "O10: a message to {} was consumed and dead-lettered",
                    post.apid
                ));
            }
            if !consumed && !dead && !log.held.contains(&post.apid) {
                violations.push(format!(
                    "O13: an accepted message to {} reached no turn, no dead letter and no held aproc",
                    post.apid
                ));
            }
        }
        // O13: at rest every timer has fired, every effect has its result or is in doubt,
        // and every parent knows about each child that exited.
        for aproc in live {
            let apid = aproc.apid;
            if aproc.timer_entries().next().is_some() {
                violations.push(format!("O13: a timer of {apid} never fired"));
            }
            let waiting = aproc.effects().filter(|(_, _, in_doubt)| !in_doubt).count();
            if waiting > 0 && aproc.state != AprocState::Exited {
                violations
                    .push(format!("O13: {waiting} effects of {apid} got no result and no doubt"));
            }
        }
        for child in &log.exited {
            let Some(Some(parent)) = log.parents.get(child) else { continue };
            if !log.exited.contains(parent) && !log.child_notices.contains(&(*parent, *child)) {
                violations.push(format!("O13: {parent} was never told that {child} exited"));
            }
        }
        // The retry check (ADR-0005): a create or a message that was sent again, any number
        // of times and across power cuts, has one effect.
        for root in &self.roots {
            let made = log.created_by_key.get(&keys::idempotency_hash(&root.key)).copied();
            if made.unwrap_or(0) > 1 {
                violations.push(format!("RETRY: one create key made {made:?} aprocs"));
            }
        }
        for ((apid, _), copies) in log.msg_copies.iter().chain(&log.dead_copies) {
            if *copies > 1 {
                violations.push(format!("RETRY: a message to {apid} is in the log {copies} times"));
            }
        }
        // O6: a family is never billed more than its root's budget.
        let mut family: BTreeMap<Apid, u64> = BTreeMap::new();
        for (apid, billed) in &self.billed {
            *family.entry(log.root(*apid)).or_insert(0) += billed;
        }
        for root in &self.roots {
            let Some(apid) = root.apid else { continue };
            let billed = family.get(&apid).copied().unwrap_or(0);
            if billed > root.budget {
                violations.push(format!(
                    "O6: {apid} and its children were billed {billed} tokens of a budget of {}",
                    root.budget
                ));
            }
        }
        for text in violations {
            self.violation(text);
        }
        self.report.aprocs = log.parents.len();
        self.report.turns = log.turns.values().map(Vec::len).sum();
        self.report.held = log.held.len();
        self.report.dead_letters = log.dead.len();
        self.hash.bytes(&image);
    }
}

/// Runs the world of `seed` and returns what it found. The same seed and options always
/// give the same report.
#[must_use]
pub fn run_world(seed: u64, options: WorldOptions) -> WorldReport {
    let mut rng = Rng::new(seed ^ 0x05EE_D0FA_C311);
    let roots = (0..1 + rng.below(6))
        .map(|index| Root {
            key: format!("create-{index}").into_bytes(),
            budget: 6_000 + rng.below(150_000),
            apid: None,
        })
        .collect();
    let to_post = 10 + rng.below(70) as usize;
    // Every draw happens whatever the options are, so a seed names the same world.
    let cut_points: Vec<u64> = (0..rng.below(4)).map(|_| 3 + rng.below(90)).collect();
    // A cell with room for very few aprocs, so that parking happens all the time.
    let hot_aprocs = rng.below(3) as usize;
    let park_after = rng.below(3_000_000);
    let shelf = Shelf { rng: Rng::new(0), ram: BTreeMap::new(), cold: BTreeMap::new() };
    let mut world = World {
        rng,
        #[cfg(feature = "canary")]
        canary: options.canary,
        disk: SimDisk::new(),
        clock: Rc::new(VirtualClock::new(Nanos(1_000_000_000))),
        now: 1_000_000_000,
        roots,
        posts: Vec::new(),
        to_post,
        models: Vec::new(),
        tools: Vec::new(),
        colds: Vec::new(),
        shelf: Rc::new(RefCell::new(shelf)),
        hot_aprocs,
        park_after,
        billed: BTreeMap::new(),
        sends_seen: BTreeMap::new(),
        observed: Observed::default(),
        hash: Fnv(0xCBF2_9CE4_8422_2325),
        report: WorldReport { seed, ..WorldReport::default() },
    };
    let mut cuts = if options.crashes { cut_points } else { Vec::new() };
    cuts.sort_unstable();
    cuts.reverse();

    let mut boot = 0;
    let mut live_hash = None;
    let mut live = Vec::new();
    'boots: loop {
        boot += 1;
        let (mut cell, mut plane, file) = match world.boot(boot) {
            Ok(parts) => parts,
            Err(error) => {
                world.violation(format!("O7: boot {boot} failed: {error}"));
                break;
            }
        };
        // A restart is over when the next cut point, counted from this boot, is reached.
        let cut_at = cuts.pop().map(|after| world.report.iterations + after);
        loop {
            world.clients_act(&mut plane);
            world.deliver(&mut plane);
            if let Err(error) = cell.run_iteration(&mut plane) {
                world.violation(format!("O13: the loop failed: {error}"));
                break 'boots;
            }
            world.report.iterations += 1;
            world.receive(&cell, &mut plane, boot);
            let step = 50_000 + world.rng.below(4_000_000);
            world.now += step;
            world.clock.advance(Nanos(step));
            if plane.failed() {
                world.violation("O13: the plane stopped with no fault injected".into());
                break 'boots;
            }
            if cut_at.is_some_and(|at| world.report.iterations >= at) {
                // The power cut. Calls to tools die with the process. The provider still
                // answers the calls it has, and the restarted kernel must drop those answers.
                let quiet = plane.settled();
                let before = plane.kernel().state_hash();
                let live: Vec<Aproc> = plane.kernel().snapshot();
                world.report.gate_drops += plane.kernel().stats().gate_drops;
                world.report.parks += plane.kernel().stats().parks;
                drop((cell, plane, file));
                let cut_seed = world.rng.next_u64();
                world.disk.power_cut(cut_seed);
                world.tools.clear();
                world.report.restarts += 1;
                // O7: what recovery rebuilds from the bytes the cut left is what the log
                // says, read by the walker. When nothing was in flight, it is also the
                // state the kernel held.
                let image = world.disk.contents(Path::new(LOG_PATH)).unwrap_or_default();
                let recovery = devlog::recover(&image);
                let config = world.config(boot);
                let batches = recovery.batches.iter().map(|batch| LoggedBatch {
                    shard: batch.shard,
                    owner_epoch: batch.owner_epoch,
                    boot: batch.boot,
                    bytes: &batch.bytes,
                });
                let walk = Walk::of(&recovery.batches, &config.generation_key);
                match (Kernel::replay(config, batches), walk) {
                    (Ok(replayed), Ok(walk)) => {
                        let rebuilt: Vec<Aproc> = replayed.snapshot();
                        world.compare("after a power cut", &walk, &rebuilt);
                        if quiet {
                            world.report.quiet_cuts += 1;
                            world.compare("at a quiet power cut", &walk, &live);
                            if replayed.state_hash() != before {
                                world.violation(
                                    "O7: the state after a quiet power cut is not the state before it"
                                        .into(),
                                );
                            }
                        }
                    }
                    (Err(error), _) => {
                        world.violation(format!("O7: the log does not replay: {error:?}"))
                    }
                    (_, Err(error)) => {
                        world.violation(format!("O7: the log does not decode: {error}"))
                    }
                }
                continue 'boots;
            }
            if world.at_rest(&plane) {
                live_hash = Some(plane.kernel().state_hash());
                live = plane.kernel().snapshot();
                world.report.gate_drops += plane.kernel().stats().gate_drops;
                world.report.parks += plane.kernel().stats().parks;
                break 'boots;
            }
            if world.report.iterations >= ITERATION_LIMIT {
                let waiting = world.posts.iter().filter(|post| !post.answered).count();
                world.violation(format!(
                    "O13: not at rest after {ITERATION_LIMIT} iterations ({waiting} posts unanswered, {} model calls and {} tool calls open)",
                    world.models.len(),
                    world.tools.len()
                ));
                live_hash = Some(plane.kernel().state_hash());
                live = plane.kernel().snapshot();
                break 'boots;
            }
        }
    }
    // The last power cut: the world is at rest, so nothing may be lost.
    let cut_seed = world.rng.next_u64();
    world.disk.power_cut(cut_seed);
    if let Some(live_hash) = live_hash {
        world.check_the_end(live_hash, &live);
    }
    world.report.accepted = world.posts.iter().filter(|post| post.accepted).count();
    world.hash.u64(world.report.iterations);
    world.report.trace_hash = world.hash.0;
    world.report
}
