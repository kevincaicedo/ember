//! The kernel core (phase M0.3): the aproc table, the mailbox, the slice machine and
//! recovery. No I/O happens here.
//!
//! The kernel takes events (a request, a model's answer, a tool's result, a timer) and
//! turns them into log records. Three rules shape the code:
//!
//! - **The table is a function of the log.** One function, [`Kernel::apply`], changes an
//!   aproc's durable state, and it takes a record. The live path stages a record and
//!   applies it. Recovery reads the same records and applies them again.
//! - **Commit, then act** (ADR-0003 D4). Whatever leaves the kernel waits until the batch
//!   that holds its record is durable: an acknowledgement, a model call, a tool send.
//! - **Nothing held across a suspension is trusted after it.** A slice suspends while its
//!   records become durable and while the model answers. Each resume looks the aproc up
//!   again and checks a typed gate: the attempt id and the boot counter.
//!
//! A slice follows ADR-0003 D2: 1 Hydrate, 2 Assemble, 3 Check, 4 Attempt, 5 Complete,
//! 6 Commit, 7 Dispatch, 8 Yield.
//!
//! What M0 leaves out: policy (every call is allowed; M2), effect recovery beyond a re-send
//! (M2), money (budgets count tokens), and more than one shard per cell.

use std::collections::{BTreeMap, VecDeque};
use std::ops::Bound;

use ember_types::keys;
use ember_types::{
    Apid, AprocState, Attempt, AttemptFailed, BatchView, BatchWriter, Blob, Body, Create,
    DeadLetter, DeadReason, DecodeError, DoubtReason, Durability, EffectAttempt, EffectClass,
    FailReason, Flags, Hash16, Hash32, Head, HeldReason, INLINE_BODY_MAX, InDoubt, Intent,
    KEY_BYTES, Msg, MsgSource, Outcome, PAYLOAD_V1, Payload, Ref, ResultRecord, ResultStatus,
    SchedClass, SealContext, SendKind, Signal, Spawn, State, StopReason, Syscall, Taint, Text,
    TimerOp, Turn, Usage, Verdict, genesis_hash, open, seal, shard_id, tenant_key,
};
use inf_foundation::time::Nanos;

use crate::park::{ParkStore, RamPark, Taken};
use crate::sched::Scheduler;
use crate::wheel::TimerWheel;

mod record;

/// The idempotency window, in log time (ADR-0005 D7).
const DAY_NANOS: u64 = 24 * 60 * 60 * 1_000_000_000;
/// The slots of one shard (ADR-0005 D1).
const SLOTS_PER_SHARD: u16 = 64;

/// A bug planted on purpose, so that a check can be shown to catch it. Only a build with
/// the `canary` feature can turn one on.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Planted {
    /// Acknowledge a request before its record is durable (oracle O1).
    AckBeforeDurable,
    /// Send an effect before its intent is durable (oracle O4).
    SendBeforeIntent,
    /// Start a model call without charging the budget (oracle O6).
    NoCharge,
    /// Change an aproc's state without a record (oracle O7).
    UnloggedMutation,
    /// Advance the mailbox cursor without a turn (oracle O10).
    CursorWithoutTurn,
    /// Drop the wake-up on some mailbox appends (oracle O13).
    DropWake,
    /// Hand out what leaves the kernel in the order of a map with a random hasher (the
    /// determinism check).
    RandomOrder,
    /// Park an aproc without what it has spent (oracle O7).
    ParkForgets,
    /// Drop every other event that arrives while a parked record is read from disk,
    /// starting with the first (oracle O13).
    DropArrival,
    /// Treat a request that repeats an idempotency key as a new one (the retry check).
    ForgetKeys,
}

/// What a kernel is, and its limits.
#[derive(Clone, Debug)]
pub struct KernelConfig {
    /// The fleet's id, which seeds every shard's hash chain.
    pub fleet_id: [u8; 16],
    /// The group this cell's shard belongs to.
    pub group: u16,
    /// The shard's index in its group, below 256.
    pub shard: u16,
    /// The owner epoch, below 2^24.
    pub owner_epoch: u32,
    /// The owner's boot counter: one more on every start.
    pub boot: u64,
    /// The key generation.
    pub key_id: u32,
    /// The key of that generation.
    pub generation_key: [u8; KEY_BYTES],
    /// The most new input tokens one slice takes from the mailbox (ADR-0003 D3).
    pub slice_token_cap: u32,
    /// The output tokens reserved for a model call.
    pub max_output_tokens: u32,
    /// The failed attempts in a row after which an aproc is held.
    pub max_attempts: u16,
    /// The aprocs the cell keeps in memory before it parks quiet ones (ADR-0003 D6). It
    /// stands in for a budget in bytes.
    pub hot_aprocs: usize,
    /// An aproc used in the last `park_after` nanoseconds is never parked.
    pub park_after: u64,
    /// The planted bug to run with.
    #[cfg(feature = "canary")]
    pub canary: Option<Planted>,
}

impl KernelConfig {
    /// A configuration for one development cell: shard 0 of group 0, epoch 1.
    #[must_use]
    pub fn dev(boot: u64) -> KernelConfig {
        KernelConfig {
            fleet_id: [0; 16],
            group: 0,
            shard: 0,
            owner_epoch: 1,
            boot,
            key_id: 1,
            generation_key: [0x45; KEY_BYTES],
            slice_token_cap: 8_000,
            max_output_tokens: 1_024,
            max_attempts: 3,
            hot_aprocs: 65_536,
            park_after: 10_000_000_000,
            #[cfg(feature = "canary")]
            canary: None,
        }
    }
}

/// A request to create an aproc.
#[derive(Clone, Debug)]
pub struct CreateRequest {
    /// The tenant.
    pub tenant: u32,
    /// The hash of the request's idempotency key.
    pub key: Hash16,
    /// The hash of the request's body.
    pub body_hash: Hash16,
    /// The agent's name.
    pub agent: Text,
    /// The agent's version.
    pub agent_version: u32,
    /// The scheduling class.
    pub class: SchedClass,
    /// The token budget.
    pub budget_tokens: u64,
}

/// What [`Kernel::create`] did.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Created {
    /// A new aproc. [`Outbound::Created`] follows when it is durable.
    New(Apid),
    /// The key was used before with the same body: the aproc that request made.
    Existing(Apid),
    /// The key was used before with another body.
    Mismatch,
    /// The first request with this key is not durable yet: `409`, try again.
    Committing,
    /// The slot has no apid left in this epoch.
    Exhausted,
}

/// A message for an aproc's mailbox.
#[derive(Clone, Debug)]
pub struct Incoming {
    /// The message's id.
    pub msg_id: Hash16,
    /// Where it came from.
    pub source: MsgSource,
    /// The aproc that sent it.
    pub sender: Option<Apid>,
    /// The estimated input tokens.
    pub tokens: u32,
    /// The message.
    pub body: Vec<u8>,
}

/// What [`Kernel::post`] did.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Posted {
    /// Appended. [`Outbound::Accepted`] follows when it is durable.
    Accepted {
        /// The message's position in its aproc.
        aseq: u64,
    },
    /// The id was seen in the last 24 hours with the same body.
    Duplicate {
        /// The position of the first copy.
        aseq: u64,
    },
    /// The id was seen in the last 24 hours with another body.
    Mismatch,
    /// The first copy is not durable yet: `409`, try again. Answering "duplicate" now would
    /// acknowledge a message a crash can still lose.
    Committing,
    /// The aproc is parked and its record is being read from disk. The answer follows as
    /// [`Outbound::Accepted`] or [`Outbound::Gone`].
    Waking,
    /// No such aproc.
    Unknown,
    /// The aproc has exited, and the message was dead-lettered now. [`Outbound::Gone`]
    /// follows when the dead letter is durable.
    DeadLettered,
    /// The aproc has exited, and this message's dead letter is durable: `410` now. This is
    /// the answer to a repeat, so no [`Outbound::Gone`] follows.
    Gone,
}

/// One thing the model asked for in a turn.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Call {
    /// Call a tool.
    Tool {
        /// The tool's name.
        tool: String,
        /// The effect's class.
        class: EffectClass,
        /// The arguments.
        args: Vec<u8>,
    },
    /// Sleep, then run again.
    Sleep {
        /// How long.
        nanos: u64,
    },
    /// Create a child.
    Spawn {
        /// The tokens to give it, from the parent's budget.
        budget_tokens: u64,
    },
    /// Finish for good.
    Exit,
}

/// A model's whole answer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Completion {
    /// The model that answered.
    pub model: Text,
    /// The tokens billed.
    pub usage: Usage,
    /// Why it stopped.
    pub stop: StopReason,
    /// The output.
    pub output: Vec<u8>,
    /// What the output asks for, in order.
    pub calls: Vec<Call>,
    /// How long the call took.
    pub duration_ms: u32,
}

/// How a model call ended.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ModelOutcome {
    /// The model answered.
    Completed(Completion),
    /// The call failed.
    Failed {
        /// Why.
        reason: FailReason,
        /// The provider's HTTP status, or 0.
        status: u16,
        /// The tokens billed, when the provider said.
        usage: Option<Usage>,
    },
}

/// How a tool call ended.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ToolOutcome {
    /// How it ended.
    pub status: ResultStatus,
    /// The tool's own status.
    pub code: u32,
    /// The output.
    pub output: Vec<u8>,
}

/// Something that leaves the kernel. Each one is released only when the record it depends
/// on is durable.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Outbound {
    /// The `201` of a create.
    Created {
        /// The new aproc.
        apid: Apid,
        /// The request's key hash.
        key: Hash16,
    },
    /// The `202` of a message.
    Accepted {
        /// The aproc.
        apid: Apid,
        /// The message's id.
        msg_id: Hash16,
        /// The message's position in its aproc.
        aseq: u64,
    },
    /// The `410` of a message to an exited aproc.
    Gone {
        /// The aproc.
        apid: Apid,
        /// The message's id.
        msg_id: Hash16,
    },
    /// Start a model call. Answer with [`Kernel::model_done`].
    ModelCall {
        /// The aproc.
        apid: Apid,
        /// The attempt's id.
        attempt_aseq: u64,
        /// The boot the attempt belongs to. An answer for another boot is dropped.
        boot: u64,
        /// The number of this try, from 1.
        attempt: u16,
        /// The input tokens.
        input_tokens: u32,
        /// The output tokens reserved.
        max_output_tokens: u32,
    },
    /// Send an effect. Answer with [`Kernel::tool_done`].
    ToolSend {
        /// The aproc.
        apid: Apid,
        /// The effect's key.
        key: Hash16,
        /// The tool.
        tool: String,
        /// The effect's class.
        class: EffectClass,
        /// The arguments.
        args: Vec<u8>,
        /// The number of this send, from 1.
        send: u16,
    },
    /// A turn is committed and visible.
    TurnCommitted {
        /// The aproc.
        apid: Apid,
        /// The turn's position in its aproc.
        aseq: u64,
    },
    /// An aproc was held, released or exited.
    StateChanged {
        /// The aproc.
        apid: Apid,
        /// The new state.
        to: AprocState,
        /// Why, for a hold.
        reason: HeldReason,
    },
    /// A parked aproc is needed and its record is on disk. The host reads it and calls
    /// [`Kernel::hydrated`]. This one does not wait for the log: it changes nothing a
    /// client can see.
    ColdRead {
        /// The aproc.
        apid: Apid,
    },
}

/// A message waiting in a mailbox.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Pending {
    /// Its position in the aproc.
    pub aseq: u64,
    /// Its id.
    pub msg_id: Hash16,
    /// Its estimated input tokens.
    pub tokens: u32,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct OpenAttempt {
    aseq: u64,
    reserved: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct OpenEffect {
    class: EffectClass,
    tool: String,
    args: Vec<u8>,
    sends: u16,
    in_doubt: bool,
}

/// Where a running slice is. This lives only in memory: after a crash, recovery decides
/// from the log (ADR-0003 D5).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum Slice {
    /// No slice is running.
    Idle,
    /// State 4: the `Attempt` is staged. The call starts when it is durable.
    AttemptStaged { attempt_aseq: u64, taken_upto: u64 },
    /// State 5: the model is answering.
    Calling { attempt_aseq: u64, taken_upto: u64 },
    /// State 6: the turn's record group is staged. Dispatch follows when it is durable.
    CommitStaged,
}

/// One aproc, as the kernel holds it in memory.
#[derive(Clone, Debug)]
pub struct Aproc {
    /// Its id.
    pub apid: Apid,
    /// Its tenant.
    pub tenant: u32,
    /// The aproc that spawned it.
    pub parent: Option<Apid>,
    /// Its scheduling class.
    pub class: SchedClass,
    /// Its lifecycle state.
    pub state: AprocState,
    /// Why it is held.
    pub held: HeldReason,
    /// The position of its last record.
    pub aseq: u64,
    /// The `sseq` of its last record.
    pub head_sseq: u64,
    /// The messages no turn has consumed yet, oldest first.
    pub mailbox: VecDeque<Pending>,
    /// The mailbox cursor: the position of the last consumed message.
    pub mailbox_upto: u64,
    /// The tokens it may still spend.
    pub budget_tokens: u64,
    /// The tokens it has spent.
    pub spent_tokens: u64,
    /// The model attempts that failed since its last turn.
    pub failed_in_a_row: u16,
    /// Its committed turns.
    pub turns: u64,
    /// The children it spawned.
    pub children: u32,
    open_attempt: Option<OpenAttempt>,
    effects: BTreeMap<Hash16, OpenEffect>,
    timers: BTreeMap<u64, u64>,
    slice: Slice,
    /// When it was last used, on the loop's clock. In memory only: it decides who is parked.
    used: u64,
}

impl Aproc {
    /// The effects that have an intent and no result yet.
    #[must_use]
    pub fn open_effects(&self) -> usize {
        self.effects.len()
    }

    /// The timers that are set.
    #[must_use]
    pub fn timers(&self) -> usize {
        self.timers.len()
    }

    /// Whether a slice is running.
    #[must_use]
    pub fn in_slice(&self) -> bool {
        self.slice != Slice::Idle
    }

    /// The model attempt with no outcome yet: its position and the tokens it reserved.
    #[must_use]
    pub fn open_attempt(&self) -> Option<(u64, u64)> {
        self.open_attempt.as_ref().map(|open| (open.aseq, open.reserved))
    }

    /// Each open effect: its key, the number of its last send, and whether it is in doubt.
    pub fn effects(&self) -> impl Iterator<Item = (Hash16, u16, bool)> + '_ {
        self.effects.iter().map(|(key, effect)| (*key, effect.sends, effect.in_doubt))
    }

    /// Each timer that is set: its id and its deadline.
    pub fn timer_entries(&self) -> impl Iterator<Item = (u64, u64)> + '_ {
        self.timers.iter().map(|(timer, at)| (*timer, *at))
    }
}

#[derive(Copy, Clone, Debug)]
struct Seen {
    time: u64,
    body_hash: Hash16,
    aseq: u64,
    sseq: u64,
    dead: bool,
}

#[derive(Copy, Clone, Debug)]
struct CreateSeen {
    apid: Apid,
    body_hash: Hash16,
    time: u64,
    sseq: u64,
}

/// All the kernel keeps of a parked aproc. Its record is in the store.
#[derive(Copy, Clone, Debug)]
struct Parked {
    /// Whether its record is being read from disk.
    reading: bool,
}

/// Something that arrived for an aproc whose record is being read from disk.
#[derive(Debug)]
enum Arrival {
    Post(Incoming),
    Signal(Signal),
    Timer(u64),
    Tool(Hash16, ToolOutcome),
    ChildExit(Apid),
}

/// Whether an aproc can be used now.
enum Touch {
    /// It is in memory.
    Hot,
    /// It is parked, and its record is being read from disk.
    Reading,
    /// There is no such aproc.
    Unknown,
}

#[derive(Debug)]
struct Staged {
    tenant: u32,
    payload: Payload,
}

/// What happens when a batch becomes durable.
#[derive(Debug)]
enum After {
    Out(Outbound),
    /// State 4 to 5: the attempt is durable, so the call may start.
    Calling {
        apid: Apid,
        attempt_aseq: u64,
    },
    /// State 6 to 8: the turn is durable. The slice is over.
    SliceDone {
        apid: Apid,
    },
}

/// One batch, ready for the log.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SealedBatch {
    /// The `shard` of the log's envelope.
    pub shard: u32,
    /// The owner epoch.
    pub owner_epoch: u64,
    /// The batch.
    pub bytes: Vec<u8>,
    /// The `sseq` of its last record. Hand it to [`Kernel::on_durable`] when the batch is
    /// durable.
    pub sseq_last: u64,
}

/// One batch read back from the log.
#[derive(Copy, Clone, Debug)]
pub struct LoggedBatch<'a> {
    /// The `shard` of the log's envelope.
    pub shard: u32,
    /// The owner epoch.
    pub owner_epoch: u64,
    /// The boot counter of the owner that wrote it.
    pub boot: u64,
    /// The batch.
    pub bytes: &'a [u8],
}

/// Why a log cannot be recovered. The cell stops: a log that fails these checks is not the
/// log this kernel wrote.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum RecoverError {
    /// A batch does not parse, or a payload does not decode.
    Decode(DecodeError),
    /// A batch belongs to another shard.
    WrongShard,
    /// A batch does not follow the one before it: its `prev_hash` or its `sseq` is wrong.
    ChainBroken {
        /// The first `sseq` of the batch.
        sseq: u64,
    },
}

/// Counters, for tests and traces.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct KernelStats {
    /// Slices started.
    pub slices: u64,
    /// Turns committed.
    pub turns: u64,
    /// Model attempts that failed.
    pub attempts_failed: u64,
    /// Answers dropped at a gate: for a slice that is over, or from another boot.
    pub gate_drops: u64,
    /// Messages dead-lettered.
    pub dead_letters: u64,
    /// Batches sealed.
    pub batches: u64,
    /// Records staged.
    pub records: u64,
    /// Mailbox appends that woke, or would have woken, an aproc.
    pub wakes: u64,
    /// Attempts closed at recovery because the cell crashed during the call.
    pub crashed_attempts: u64,
    /// Effects sent again at recovery.
    pub resends: u64,
    /// Aprocs parked.
    pub parks: u64,
    /// Parked aprocs brought back to memory.
    pub hydrations: u64,
    /// Of those, the ones whose record had to be read from disk.
    pub cold_reads: u64,
}

/// See the module documentation.
#[derive(Debug)]
pub struct Kernel {
    config: KernelConfig,
    shard: u32,
    /// The aprocs in memory.
    table: BTreeMap<Apid, Aproc>,
    /// The parked aprocs: their records are in `park`.
    parked: BTreeMap<Apid, Parked>,
    park: Box<dyn ParkStore>,
    /// What arrived for an aproc while its record was read from disk, in order.
    arrivals: BTreeMap<Apid, Vec<Arrival>>,
    /// Where the last search for aprocs to park stopped.
    hand: Option<Apid>,
    sched: Scheduler,
    wheel: TimerWheel,
    seen: BTreeMap<(Apid, Hash16), Seen>,
    creates: BTreeMap<(u32, Hash16), CreateSeen>,
    counters: BTreeMap<u16, u64>,
    next_sseq: u64,
    prev_hash: Hash32,
    /// Everything up to this `sseq` is durable.
    durable: u64,
    staged: Vec<Staged>,
    /// The blobs of the batch being built or replayed, by `sseq`.
    blobs: BTreeMap<u64, Vec<u8>>,
    after: Vec<After>,
    waiting: VecDeque<(u64, Vec<After>)>,
    out: Vec<Outbound>,
    failed: bool,
    stats: KernelStats,
}

fn total(usage: &Usage) -> u64 {
    u64::from(usage.input)
        + u64::from(usage.output)
        + u64::from(usage.cache_read)
        + u64::from(usage.cache_write)
}

impl Kernel {
    /// A kernel on an empty log.
    #[must_use]
    pub fn new(config: KernelConfig) -> Kernel {
        let prev_hash = genesis_hash(&config.fleet_id, config.group, config.shard);
        Kernel {
            shard: shard_id(config.group, config.shard),
            config,
            table: BTreeMap::new(),
            parked: BTreeMap::new(),
            park: Box::new(RamPark::default()),
            arrivals: BTreeMap::new(),
            hand: None,
            sched: Scheduler::default(),
            wheel: TimerWheel::new(),
            seen: BTreeMap::new(),
            creates: BTreeMap::new(),
            counters: BTreeMap::new(),
            next_sseq: 1,
            prev_hash,
            durable: 0,
            staged: Vec::new(),
            blobs: BTreeMap::new(),
            after: Vec::new(),
            waiting: VecDeque::new(),
            out: Vec::new(),
            failed: false,
            stats: KernelStats::default(),
        }
    }

    /// The same kernel with `store` as the place for parked records. Call it before
    /// anything is parked: on a new kernel, or on one that recovery just returned.
    #[must_use]
    pub fn with_park(mut self, store: Box<dyn ParkStore>) -> Kernel {
        debug_assert!(self.parked.is_empty());
        self.park = store;
        self
    }

    /// A kernel rebuilt from its log: every batch is checked against the shard's hash chain
    /// and applied. Then recovery closes what the crash left open (ADR-0003 D5): a model
    /// call with no answer becomes a failed attempt, and an effect with no result is sent
    /// again or marked in doubt, by its class. Those records are staged, not yet durable.
    ///
    /// # Errors
    /// See [`RecoverError`].
    pub fn recover<'a>(
        config: KernelConfig,
        batches: impl IntoIterator<Item = LoggedBatch<'a>>,
        now: Nanos,
    ) -> Result<Kernel, RecoverError> {
        let mut kernel = Kernel::replay(config, batches)?;
        kernel.close_what_the_crash_left_open(now);
        Ok(kernel)
    }

    /// The state a log defines, and nothing more: every batch checked and applied, with no
    /// new record staged. [`Kernel::recover`] is this plus closing what a crash left open.
    ///
    /// # Errors
    /// See [`RecoverError`].
    pub fn replay<'a>(
        config: KernelConfig,
        batches: impl IntoIterator<Item = LoggedBatch<'a>>,
    ) -> Result<Kernel, RecoverError> {
        let mut kernel = Kernel::new(config);
        for logged in batches {
            if logged.shard != kernel.shard {
                return Err(RecoverError::WrongShard);
            }
            let batch = BatchView::parse(logged.bytes).map_err(RecoverError::Decode)?;
            let header = *batch.header();
            if header.sseq_first != kernel.next_sseq || header.prev_hash != kernel.prev_hash {
                return Err(RecoverError::ChainBroken { sseq: header.sseq_first });
            }
            kernel.blobs.clear();
            for record in batch.records() {
                let Some(kind) = record.header.record_type() else { continue };
                let plain = if kind.is_sealed() {
                    let key = tenant_key(&kernel.config.generation_key, record.header.tenant);
                    let context = SealContext {
                        key_id: header.key_id,
                        shard: logged.shard,
                        owner_epoch: logged.owner_epoch,
                        boot: logged.boot,
                        tenant: record.header.tenant,
                        sseq: record.header.sseq,
                        part: 0,
                        type_field: record.header.type_field,
                        ver: record.header.ver,
                    };
                    open(&key, &context, record.payload).map_err(RecoverError::Decode)?
                } else {
                    record.payload.to_vec()
                };
                let payload = Payload::decode(kind, record.header.ver, &plain)
                    .map_err(RecoverError::Decode)?;
                kernel.apply(record.header.tenant, record.header.sseq, &payload);
            }
            kernel.prev_hash = batch.chain_hash(logged.shard, logged.owner_epoch);
            kernel.next_sseq = header.sseq_first + u64::from(header.count);
        }
        kernel.blobs.clear();
        // What recovery read came from the disk.
        kernel.durable = kernel.next_sseq - 1;
        Ok(kernel)
    }

    fn planted(&self, bug: Planted) -> bool {
        #[cfg(feature = "canary")]
        {
            self.config.canary == Some(bug)
        }
        #[cfg(not(feature = "canary"))]
        {
            let _ = bug;
            false
        }
    }

    // ----- staging -----

    fn head(&self, apid: Apid, now: Nanos) -> Head {
        let aseq = self.table.get(&apid).map_or(1, |aproc| aproc.aseq + 1);
        Head { apid, aseq, time: now.0, flags: Flags::NONE }
    }

    /// Stages one record and applies it. Returns its `sseq`.
    fn stage(&mut self, tenant: u32, payload: Payload) -> u64 {
        let sseq = self.next_sseq + self.staged.len() as u64;
        self.apply(tenant, sseq, &payload);
        self.staged.push(Staged { tenant, payload });
        self.stats.records += 1;
        sseq
    }

    /// Joins the records staged from index `first` on into one record group.
    fn link(&mut self, first: usize) {
        let last = self.staged.len().saturating_sub(1);
        for staged in self.staged.iter_mut().take(last).skip(first) {
            if let Some(head) = staged.payload.head_mut() {
                head.flags = Flags::GROUP_NEXT;
            }
        }
    }

    /// A body: inline when small, otherwise a `Blob` record staged first.
    fn body(&mut self, tenant: u32, bytes: Vec<u8>) -> Body {
        if bytes.len() <= INLINE_BODY_MAX {
            return Body::Inline(bytes);
        }
        let len = u32::try_from(bytes.len()).unwrap_or(u32::MAX);
        let sseq = self.stage(tenant, Payload::Blob(Blob { bytes }));
        Body::Stored(Ref { sseq, part: 0, offset: 0, len })
    }

    fn resolve(&self, body: &Body) -> Vec<u8> {
        match body {
            Body::Inline(bytes) => bytes.clone(),
            Body::Stored(pointer) => self
                .blobs
                .get(&pointer.sseq)
                .and_then(|blob| {
                    let from = pointer.offset as usize;
                    blob.get(from..from.checked_add(pointer.len as usize)?)
                })
                .map(<[u8]>::to_vec)
                .unwrap_or_default(),
        }
    }

    /// Queues something for when the current batch is durable.
    fn defer(&mut self, outbound: Outbound) {
        let early = match outbound {
            Outbound::Accepted { .. } | Outbound::Created { .. } => {
                self.planted(Planted::AckBeforeDurable)
            }
            Outbound::ToolSend { .. } => self.planted(Planted::SendBeforeIntent),
            _ => false,
        };
        if early {
            self.out.push(outbound);
        } else {
            self.after.push(After::Out(outbound));
        }
    }

    // ----- the one place that changes durable state -----

    /// Applies one record to the table. The live path and recovery both come through here,
    /// so what the kernel holds in memory is what its log says.
    fn apply(&mut self, tenant: u32, sseq: u64, payload: &Payload) {
        if let Payload::Blob(blob) = payload {
            self.blobs.insert(sseq, blob.bytes.clone());
            return;
        }
        // `Fence`, `EpochStart` and `Truncate` belong to M4.
        let Some(head) = payload.head() else { return };
        let (apid, aseq, time) = (head.apid, head.aseq, head.time);
        if let Payload::Create(create) = payload {
            self.table.insert(
                apid,
                Aproc {
                    apid,
                    tenant,
                    parent: create.parent,
                    class: create.class,
                    state: AprocState::Created,
                    held: HeldReason::None,
                    aseq,
                    head_sseq: sseq,
                    mailbox: VecDeque::new(),
                    mailbox_upto: 0,
                    budget_tokens: create.budget_tokens,
                    spent_tokens: 0,
                    failed_in_a_row: 0,
                    turns: 0,
                    children: 0,
                    open_attempt: None,
                    effects: BTreeMap::new(),
                    timers: BTreeMap::new(),
                    slice: Slice::Idle,
                    used: time,
                },
            );
            self.creates.insert(
                (tenant, create.key),
                CreateSeen { apid, body_hash: create.body_hash, time, sseq },
            );
            if apid.owner_epoch() == self.config.owner_epoch {
                let counter = self.counters.entry(apid.slot()).or_insert(0);
                *counter = (*counter).max(apid.counter());
            }
            return;
        }
        let args = match payload {
            Payload::Intent(intent) => self.resolve(&intent.args),
            _ => Vec::new(),
        };
        let no_charge = self.planted(Planted::NoCharge);
        let Some(aproc) = self.table.get_mut(&apid) else { return };
        aproc.aseq = aseq;
        aproc.head_sseq = sseq;
        aproc.used = aproc.used.max(time);
        match payload {
            Payload::Msg(msg) => {
                aproc.mailbox.push_back(Pending { aseq, msg_id: msg.msg_id, tokens: msg.tokens });
                if msg.source == MsgSource::Timer {
                    let timer = timer_of(&msg.msg_id);
                    aproc.timers.remove(&timer);
                    self.wheel.cancel(apid, timer);
                }
                let seen = Seen { time, body_hash: msg.body_hash, aseq, sseq, dead: false };
                self.seen.insert((apid, msg.msg_id), seen);
            }
            Payload::DeadLetter(dead) => {
                aproc.mailbox.retain(|pending| pending.msg_id != dead.msg_id);
                let seen = Seen { time, body_hash: dead.body_hash, aseq, sseq, dead: true };
                self.seen.insert((apid, dead.msg_id), seen);
            }
            Payload::Attempt(attempt) => {
                let reserved = if no_charge {
                    0
                } else {
                    u64::from(attempt.est_input_tokens) + u64::from(attempt.max_output_tokens)
                };
                aproc.budget_tokens = aproc.budget_tokens.saturating_sub(reserved);
                aproc.open_attempt = Some(OpenAttempt { aseq, reserved });
            }
            Payload::AttemptFailed(failed) => {
                settle(aproc, total(&failed.usage));
                if failed.reason != FailReason::HedgeLost {
                    aproc.failed_in_a_row = aproc.failed_in_a_row.saturating_add(1);
                }
            }
            Payload::Turn(turn) => {
                settle(aproc, total(&turn.usage));
                aproc.failed_in_a_row = 0;
                aproc.turns += 1;
                aproc.mailbox_upto = turn.mailbox_upto;
                while aproc.mailbox.front().is_some_and(|m| m.aseq <= turn.mailbox_upto) {
                    aproc.mailbox.pop_front();
                }
                for op in &turn.timers {
                    if op.at == 0 {
                        aproc.timers.remove(&op.timer);
                        self.wheel.cancel(apid, op.timer);
                    } else {
                        aproc.timers.insert(op.timer, op.at);
                        self.wheel.set(apid, op.timer, Nanos(op.at));
                    }
                }
            }
            Payload::Intent(intent) => {
                let effect = OpenEffect {
                    class: intent.class,
                    tool: intent.tool.as_str().to_owned(),
                    args,
                    sends: 1,
                    in_doubt: false,
                };
                aproc.effects.insert(intent.key, effect);
            }
            Payload::EffectAttempt(again) => {
                if let Some(effect) = aproc.effects.get_mut(&again.key) {
                    effect.sends = again.attempt;
                }
            }
            Payload::InDoubt(doubt) => {
                if let Some(effect) = aproc.effects.get_mut(&doubt.key) {
                    effect.in_doubt = true;
                }
            }
            Payload::Result(result) => {
                aproc.effects.remove(&result.key);
            }
            Payload::Spawn(spawn) => {
                aproc.budget_tokens = aproc.budget_tokens.saturating_sub(spawn.budget_tokens);
                aproc.children += 1;
            }
            Payload::State(state) => {
                aproc.state = state.to;
                aproc.held = state.reason;
                if state.to == AprocState::Exited {
                    for (timer, _) in std::mem::take(&mut aproc.timers) {
                        self.wheel.cancel(apid, timer);
                    }
                }
            }
            _ => {}
        }
    }

    /// Puts the aproc where its state says it belongs: in a run queue, or waiting.
    fn refresh(&mut self, apid: Apid) {
        let Some(aproc) = self.table.get_mut(&apid) else { return };
        if matches!(aproc.state, AprocState::Held | AprocState::Exited | AprocState::Moving) {
            self.sched.remove(apid);
            return;
        }
        // The start rule (ADR-0003 D3): a slice starts only when every tool call of the
        // last turn has its result.
        let ready = !aproc.mailbox.is_empty()
            && aproc.effects.is_empty()
            && aproc.open_attempt.is_none()
            && aproc.slice == Slice::Idle;
        if ready {
            aproc.state = AprocState::Runnable;
            self.sched.push(aproc.class, apid);
        } else if aproc.state != AprocState::Created || !aproc.mailbox.is_empty() {
            aproc.state = AprocState::Awaiting;
        }
    }

    /// A mailbox append wakes its aproc.
    fn wake(&mut self, apid: Apid) {
        self.stats.wakes += 1;
        if self.planted(Planted::DropWake) && self.stats.wakes.is_multiple_of(4) {
            return;
        }
        self.refresh(apid);
    }

    fn hold(&mut self, now: Nanos, apid: Apid, reason: HeldReason, signal: Signal) {
        let Some(aproc) = self.table.get(&apid) else { return };
        let (tenant, from) = (aproc.tenant, aproc.state);
        let head = self.head(apid, now);
        let state = State {
            head,
            from,
            to: AprocState::Held,
            reason,
            signal,
            key: None,
            by: Vec::new(),
            detail: Body::empty(),
        };
        self.stage(tenant, Payload::State(state));
        self.defer(Outbound::StateChanged { apid, to: AprocState::Held, reason });
        self.refresh(apid);
    }

    fn dead_letter(&mut self, now: Nanos, apid: Apid, tenant: u32, message: Incoming) {
        let body_hash = keys::body_hash(&message.body);
        let body = self.body(tenant, message.body);
        let head = self.head(apid, now);
        let dead = DeadLetter {
            head,
            msg_id: message.msg_id,
            body_hash,
            source: message.source,
            sender: message.sender,
            reason: DeadReason::Exited,
            taint: Taint::public(),
            body,
        };
        self.stage(tenant, Payload::DeadLetter(dead));
        self.stats.dead_letters += 1;
        self.defer(Outbound::Gone { apid, msg_id: message.msg_id });
    }

    fn append(&mut self, now: Nanos, apid: Apid, tenant: u32, message: Incoming) -> u64 {
        let body_hash = keys::body_hash(&message.body);
        let body = self.body(tenant, message.body);
        let head = self.head(apid, now);
        let aseq = head.aseq;
        let msg = Msg {
            head,
            msg_id: message.msg_id,
            body_hash,
            source: message.source,
            sender: message.sender,
            taint: Taint::public(),
            tokens: message.tokens,
            body,
        };
        self.stage(tenant, Payload::Msg(msg));
        aseq
    }

    // ----- requests -----

    /// Creates an aproc. The same key with the same body returns the first aproc.
    pub fn create(&mut self, now: Nanos, request: CreateRequest) -> Created {
        if !self.planted(Planted::ForgetKeys)
            && let Some(seen) = self.creates.get(&(request.tenant, request.key))
            && now.0.saturating_sub(seen.time) < DAY_NANOS
        {
            return if seen.body_hash != request.body_hash {
                Created::Mismatch
            } else if seen.sseq > self.durable {
                Created::Committing
            } else {
                Created::Existing(seen.apid)
            };
        }
        // The slot is a function of the key, so a retry lands on the same slot.
        let slot = u16::from(request.key[0]) % SLOTS_PER_SHARD;
        let Some(apid) = self.allocate(slot) else { return Created::Exhausted };
        let create = Create {
            head: self.head(apid, now),
            key: request.key,
            body_hash: request.body_hash,
            agent: request.agent,
            agent_version: request.agent_version,
            parent: None,
            class: request.class,
            durability: Durability::Local,
            subject: Vec::new(),
            taint: Taint::public(),
            budget_tokens: request.budget_tokens,
            budget_micros: 0,
        };
        self.stage(request.tenant, Payload::Create(create));
        self.defer(Outbound::Created { apid, key: request.key });
        Created::New(apid)
    }

    /// The next apid of slot `index` of this shard.
    fn allocate(&mut self, index: u16) -> Option<Apid> {
        let slot = self.config.shard * SLOTS_PER_SHARD + index % SLOTS_PER_SHARD;
        let counter = self.counters.get(&slot).copied().unwrap_or(0) + 1;
        Apid::new(self.config.group, slot, self.config.owner_epoch, counter).ok()
    }

    /// Appends a message to an aproc's mailbox.
    pub fn post(&mut self, now: Nanos, apid: Apid, message: Incoming) -> Posted {
        match self.touch(now, apid) {
            Touch::Unknown => Posted::Unknown,
            Touch::Hot => self.post_hot(now, apid, message),
            Touch::Reading => {
                // The index of ids is in memory, so a repeat is answered without the record.
                if let Some(answer) = self.repeat(now, apid, &message) {
                    return answer;
                }
                // A client that sends again while the read is under way adds nothing.
                let queue = self.arrivals.entry(apid).or_default();
                let waiting = queue.iter().any(
                    |arrival| matches!(arrival, Arrival::Post(held) if held.msg_id == message.msg_id),
                );
                if !waiting {
                    queue.push(Arrival::Post(message));
                }
                Posted::Waking
            }
        }
    }

    /// The answer to a message whose id was seen in the last 24 hours.
    fn repeat(&self, now: Nanos, apid: Apid, message: &Incoming) -> Option<Posted> {
        let seen = self.seen.get(&(apid, message.msg_id))?;
        if now.0.saturating_sub(seen.time) >= DAY_NANOS || self.planted(Planted::ForgetKeys) {
            return None;
        }
        Some(if seen.body_hash != keys::body_hash(&message.body) {
            Posted::Mismatch
        } else if seen.sseq > self.durable {
            Posted::Committing
        } else if seen.dead {
            Posted::Gone
        } else {
            Posted::Duplicate { aseq: seen.aseq }
        })
    }

    fn post_hot(&mut self, now: Nanos, apid: Apid, message: Incoming) -> Posted {
        let Some(aproc) = self.table.get(&apid) else { return Posted::Unknown };
        let (tenant, exited) = (aproc.tenant, aproc.state == AprocState::Exited);
        if let Some(answer) = self.repeat(now, apid, &message) {
            return answer;
        }
        if exited {
            self.dead_letter(now, apid, tenant, message);
            return Posted::DeadLettered;
        }
        let msg_id = message.msg_id;
        let aseq = self.append(now, apid, tenant, message);
        self.defer(Outbound::Accepted { apid, msg_id, aseq });
        self.wake(apid);
        Posted::Accepted { aseq }
    }

    /// Applies a signal: out of band, so it does not wait for a slice (ADR-0003 D3). Returns
    /// whether it changed the aproc, or will once its record is back from disk.
    pub fn signal(&mut self, now: Nanos, apid: Apid, signal: Signal) -> bool {
        match self.touch(now, apid) {
            Touch::Unknown => false,
            Touch::Hot => self.signal_hot(now, apid, signal),
            Touch::Reading => {
                self.arrivals.entry(apid).or_default().push(Arrival::Signal(signal));
                true
            }
        }
    }

    fn signal_hot(&mut self, now: Nanos, apid: Apid, signal: Signal) -> bool {
        let Some(aproc) = self.table.get(&apid) else { return false };
        let (tenant, from, held) = (aproc.tenant, aproc.state, aproc.held);
        match signal {
            Signal::None => false,
            Signal::Hold => {
                if matches!(from, AprocState::Held | AprocState::Exited) {
                    return false;
                }
                self.hold(now, apid, HeldReason::Signal, Signal::Hold);
                true
            }
            Signal::Release => {
                if from != AprocState::Held {
                    return false;
                }
                let state = State {
                    head: self.head(apid, now),
                    from,
                    to: AprocState::Awaiting,
                    reason: HeldReason::None,
                    signal,
                    key: None,
                    by: Vec::new(),
                    detail: Body::empty(),
                };
                self.stage(tenant, Payload::State(state));
                // Released by a person: the count of failed attempts starts again.
                if held == HeldReason::AttemptsExhausted
                    && let Some(aproc) = self.table.get_mut(&apid)
                {
                    aproc.failed_in_a_row = 0;
                }
                let to = AprocState::Awaiting;
                self.defer(Outbound::StateChanged { apid, to, reason: HeldReason::None });
                self.refresh(apid);
                true
            }
            Signal::Cancel => {
                if from == AprocState::Exited {
                    return false;
                }
                self.exit(now, apid, signal);
                true
            }
        }
    }

    /// Ends an aproc: the state record, a dead letter for every message still waiting, and
    /// a message to its parent.
    fn exit(&mut self, now: Nanos, apid: Apid, signal: Signal) {
        let Some(aproc) = self.table.get_mut(&apid) else { return };
        let (tenant, from, parent) = (aproc.tenant, aproc.state, aproc.parent);
        // A model call that is still open is over: its answer will be dropped at the gate.
        let open = aproc.open_attempt.clone();
        aproc.slice = Slice::Idle;
        if let Some(open) = open {
            let failed = AttemptFailed {
                head: self.head(apid, now),
                attempt_aseq: open.aseq,
                reason: FailReason::Signal,
                status: 0,
                usage_reported: false,
                usage: Usage {
                    input: saturate(open.reserved),
                    output: 0,
                    cache_read: 0,
                    cache_write: 0,
                },
                cost: 0,
            };
            self.stage(tenant, Payload::AttemptFailed(failed));
        }
        let state = State {
            head: self.head(apid, now),
            from,
            to: AprocState::Exited,
            reason: HeldReason::None,
            signal,
            key: None,
            by: Vec::new(),
            detail: Body::empty(),
        };
        self.stage(tenant, Payload::State(state));
        let waiting: Vec<Pending> =
            self.table.get(&apid).map(|a| a.mailbox.iter().cloned().collect()).unwrap_or_default();
        for pending in waiting {
            // The body stays in the `Msg` record. The dead letter names the message.
            let body_hash = self.seen.get(&(apid, pending.msg_id)).map_or([0; 16], |s| s.body_hash);
            let dead = DeadLetter {
                head: self.head(apid, now),
                msg_id: pending.msg_id,
                body_hash,
                source: MsgSource::Client,
                sender: None,
                reason: DeadReason::Exited,
                taint: Taint::public(),
                body: Body::empty(),
            };
            self.stage(tenant, Payload::DeadLetter(dead));
            self.stats.dead_letters += 1;
            self.defer(Outbound::Gone { apid, msg_id: pending.msg_id });
        }
        let to = AprocState::Exited;
        self.defer(Outbound::StateChanged { apid, to, reason: HeldReason::None });
        self.refresh(apid);
        if let Some(parent) = parent {
            match self.touch(now, parent) {
                Touch::Hot => self.child_exit_hot(now, parent, apid),
                Touch::Reading => {
                    self.arrivals.entry(parent).or_default().push(Arrival::ChildExit(apid));
                }
                Touch::Unknown => {}
            }
        }
    }

    /// Tells a parent that a child exited. The message's id is a function of the child, so
    /// telling it twice appends once. Recovery relies on that (ADR-0003 D5).
    fn child_exit_hot(&mut self, now: Nanos, parent: Apid, child: Apid) {
        let Some(parent_aproc) = self.table.get(&parent) else { return };
        let msg_id = keys::child_exit_msg_id(child);
        if parent_aproc.state == AprocState::Exited || self.seen.contains_key(&(parent, msg_id)) {
            return;
        }
        let tenant = parent_aproc.tenant;
        let notice = Incoming {
            msg_id,
            source: MsgSource::Child,
            sender: Some(child),
            tokens: 16,
            body: Vec::new(),
        };
        self.append(now, parent, tenant, notice);
        self.wake(parent);
    }

    // ----- parking -----

    /// Makes an aproc usable: it is in memory, or its record is on its way from disk.
    fn touch(&mut self, now: Nanos, apid: Apid) -> Touch {
        if let Some(aproc) = self.table.get_mut(&apid) {
            aproc.used = aproc.used.max(now.0);
            return Touch::Hot;
        }
        match self.parked.get(&apid) {
            None => return Touch::Unknown,
            Some(parked) if parked.reading => return Touch::Reading,
            Some(_) => {}
        }
        match self.park.take(apid) {
            Taken::Ram(record) => {
                if self.hydrate(now, apid, &record) {
                    Touch::Hot
                } else {
                    Touch::Unknown
                }
            }
            Taken::Cold => {
                if let Some(parked) = self.parked.get_mut(&apid) {
                    parked.reading = true;
                }
                self.stats.cold_reads += 1;
                self.out.push(Outbound::ColdRead { apid });
                Touch::Reading
            }
            Taken::Missing => {
                // A parked aproc whose record is gone cannot be served. Stop, and let a
                // restart rebuild it from the log.
                self.failed = true;
                Touch::Unknown
            }
        }
    }

    /// Puts a parked record back in memory.
    fn hydrate(&mut self, now: Nanos, apid: Apid, record: &[u8]) -> bool {
        match Aproc::from_record(record, now.0) {
            Ok(aproc) if aproc.apid == apid => {
                self.parked.remove(&apid);
                self.table.insert(apid, aproc);
                self.stats.hydrations += 1;
                true
            }
            _ => {
                self.failed = true;
                false
            }
        }
    }

    /// The bytes of a cold read are back. What arrived for the aproc meanwhile is applied
    /// in the order it arrived (ADR-0003 D9).
    pub fn hydrated(&mut self, now: Nanos, apid: Apid, record: &[u8]) {
        if !self.parked.get(&apid).is_some_and(|parked| parked.reading)
            || !self.hydrate(now, apid, record)
        {
            return;
        }
        let arrivals = self.arrivals.remove(&apid).unwrap_or_default();
        let drop_some = self.planted(Planted::DropArrival);
        for (index, arrival) in arrivals.into_iter().enumerate() {
            if drop_some && index % 2 == 0 {
                continue;
            }
            match arrival {
                Arrival::Post(message) => {
                    self.post_hot(now, apid, message);
                }
                Arrival::Signal(signal) => {
                    self.signal_hot(now, apid, signal);
                }
                Arrival::Timer(timer) => self.timer_hot(now, apid, timer),
                Arrival::Tool(key, outcome) => self.tool_hot(now, apid, key, outcome),
                Arrival::ChildExit(child) => self.child_exit_hot(now, apid, child),
            }
        }
    }

    /// Parks aprocs that nothing is waiting to run, while more than `hot_aprocs` are in
    /// memory (ADR-0003 D6). It looks at up to `scan` aprocs from where the last call
    /// stopped, and never parks one used in the last `park_after` nanoseconds. Returns how
    /// many it parked.
    pub fn park(&mut self, now: Nanos, scan: usize) -> usize {
        if self.failed || self.table.len() <= self.config.hot_aprocs {
            return 0;
        }
        let over = self.table.len() - self.config.hot_aprocs;
        let from = self.hand.map_or(Bound::Unbounded, Bound::Excluded);
        let mut chosen = Vec::new();
        let mut last = self.hand;
        // Past the last aproc, the next search starts from the first.
        let mut next = None;
        for (looked, (apid, aproc)) in self.table.range((from, Bound::Unbounded)).enumerate() {
            if looked == scan || chosen.len() == over {
                // Stopped early: the next search goes on after the last aproc looked at.
                next = last;
                break;
            }
            last = Some(*apid);
            let quiet = aproc.slice == Slice::Idle
                && aproc.open_attempt.is_none()
                && !self.sched.contains(*apid)
                && now.0.saturating_sub(aproc.used) >= self.config.park_after;
            if quiet {
                chosen.push(*apid);
            }
        }
        self.hand = next;
        let forgets = self.planted(Planted::ParkForgets);
        let mut parked = 0;
        for apid in chosen {
            let Some(aproc) = self.table.get_mut(&apid) else { continue };
            if forgets {
                aproc.spent_tokens = 0;
            }
            // A record too large for its counts stays in memory.
            let Ok(record) = aproc.to_record() else { continue };
            self.table.remove(&apid);
            self.park.put(apid, record);
            self.parked.insert(apid, Parked { reading: false });
            parked += 1;
        }
        self.stats.parks += parked as u64;
        parked
    }

    /// Whether an aproc is parked.
    #[must_use]
    pub fn is_parked(&self, apid: Apid) -> bool {
        self.parked.contains_key(&apid)
    }

    /// How many aprocs are in memory, and how many are parked.
    #[must_use]
    pub fn residency(&self) -> (usize, usize) {
        (self.table.len(), self.parked.len())
    }

    /// Every aproc in id order, parked or not. A parked one is read back from the store,
    /// so this is for checks and inspection.
    #[must_use]
    pub fn snapshot(&self) -> Vec<Aproc> {
        let mut all: Vec<Aproc> = self.table.values().cloned().collect();
        for apid in self.parked.keys() {
            let record = self.park.peek(*apid);
            if let Some(aproc) = record.and_then(|bytes| Aproc::from_record(&bytes, 0).ok()) {
                all.push(aproc);
            }
        }
        all.sort_by_key(|aproc| aproc.apid);
        all
    }

    // ----- timers -----

    /// The earliest timer, where the cell's one loop timer belongs.
    #[must_use]
    pub fn next_deadline(&self) -> Option<Nanos> {
        self.wheel.next_deadline()
    }

    /// Fires up to `max` timers that are due. Each firing is a message whose id is the
    /// timer's, so it is consumed once like any other (ADR-0003 D8).
    pub fn fire_timers(&mut self, now: Nanos, max: usize) -> usize {
        let due = self.wheel.drain_due(now, max);
        let fired = due.len();
        for entry in due {
            match self.touch(now, entry.apid) {
                Touch::Hot => self.timer_hot(now, entry.apid, entry.timer),
                Touch::Reading => {
                    let arrival = Arrival::Timer(entry.timer);
                    self.arrivals.entry(entry.apid).or_default().push(arrival);
                }
                Touch::Unknown => {}
            }
        }
        fired
    }

    fn timer_hot(&mut self, now: Nanos, apid: Apid, timer: u64) {
        let Some(aproc) = self.table.get(&apid) else { return };
        let tenant = aproc.tenant;
        let msg_id = keys::timer_msg_id(timer);
        if self.seen.contains_key(&(apid, msg_id)) {
            return;
        }
        let message = Incoming {
            msg_id,
            source: MsgSource::Timer,
            sender: None,
            tokens: 8,
            body: Vec::new(),
        };
        self.append(now, apid, tenant, message);
        self.wake(apid);
    }

    // ----- the slice machine -----

    /// Starts up to `slices` slices, in the scheduler's order. Returns how many started.
    pub fn run(&mut self, now: Nanos, slices: u32) -> u32 {
        let mut started = 0;
        while started < slices {
            let Some((_, apid)) = self.sched.pick() else { break };
            if self.start_slice(now, apid) {
                started += 1;
            }
        }
        started
    }

    /// States 1 to 4: hydrate, assemble, check, and stage the attempt.
    fn start_slice(&mut self, now: Nanos, apid: Apid) -> bool {
        // 1 Hydrate. The run queue held only an id, so look the aproc up now.
        let Some(aproc) = self.table.get(&apid) else { return false };
        let ready = aproc.state == AprocState::Runnable
            && aproc.slice == Slice::Idle
            && aproc.effects.is_empty()
            && aproc.open_attempt.is_none();
        if !ready {
            return false;
        }
        // 2 Assemble: the pending messages, up to the token cap, and at least one.
        let mut input_tokens: u32 = 0;
        let mut taken_upto = 0;
        for pending in &aproc.mailbox {
            if taken_upto != 0
                && input_tokens.saturating_add(pending.tokens) > self.config.slice_token_cap
            {
                break;
            }
            input_tokens = input_tokens.saturating_add(pending.tokens);
            taken_upto = pending.aseq;
        }
        if taken_upto == 0 {
            return false;
        }
        let (tenant, attempt) = (aproc.tenant, aproc.failed_in_a_row + 1);
        // 3 Check. M0 has no policy. The budget must cover the whole reservation.
        let max_output_tokens = self.config.max_output_tokens;
        let reserve = u64::from(input_tokens) + u64::from(max_output_tokens);
        if aproc.budget_tokens < reserve && !self.planted(Planted::NoCharge) {
            self.hold(now, apid, HeldReason::Budget, Signal::None);
            return false;
        }
        // 4 Attempt: on record before the call, so the spend survives a crash.
        let head = self.head(apid, now);
        let attempt_aseq = head.aseq;
        let record = Attempt {
            head,
            attempt,
            model: Text::default(),
            est_input_tokens: input_tokens,
            max_output_tokens,
            est_cost: 0,
        };
        self.stage(tenant, Payload::Attempt(record));
        if let Some(aproc) = self.table.get_mut(&apid) {
            aproc.slice = Slice::AttemptStaged { attempt_aseq, taken_upto };
        }
        self.after.push(After::Calling { apid, attempt_aseq });
        let boot = self.config.boot;
        self.after.push(After::Out(Outbound::ModelCall {
            apid,
            attempt_aseq,
            boot,
            attempt,
            input_tokens,
            max_output_tokens,
        }));
        self.stats.slices += 1;
        true
    }

    /// State 5 ends: the model answered, or the call failed.
    ///
    /// The answer passes a gate first. It must belong to this boot, and to the call the
    /// aproc is waiting for. Anything else is dropped: a late answer, an answer for a slice
    /// a signal ended, an answer from before a crash.
    pub fn model_done(
        &mut self,
        now: Nanos,
        apid: Apid,
        attempt_aseq: u64,
        boot: u64,
        outcome: ModelOutcome,
    ) {
        let gate = self.table.get(&apid).and_then(|aproc| match aproc.slice {
            Slice::Calling { attempt_aseq: open, taken_upto }
                if open == attempt_aseq && boot == self.config.boot =>
            {
                Some((aproc.tenant, taken_upto))
            }
            _ => None,
        });
        let Some((tenant, taken_upto)) = gate else {
            self.stats.gate_drops += 1;
            return;
        };
        match outcome {
            ModelOutcome::Failed { reason, status, usage } => {
                let reserved = self
                    .table
                    .get(&apid)
                    .and_then(|a| a.open_attempt.as_ref())
                    .map_or(0, |o| o.reserved);
                let failed = AttemptFailed {
                    head: self.head(apid, now),
                    attempt_aseq,
                    reason,
                    status,
                    usage_reported: usage.is_some(),
                    // With no report from the provider, the whole reservation is charged.
                    usage: usage.unwrap_or(Usage {
                        input: saturate(reserved),
                        output: 0,
                        cache_read: 0,
                        cache_write: 0,
                    }),
                    cost: 0,
                };
                self.stage(tenant, Payload::AttemptFailed(failed));
                self.stats.attempts_failed += 1;
                let cursor_bug = self.planted(Planted::CursorWithoutTurn);
                let Some(aproc) = self.table.get_mut(&apid) else { return };
                aproc.slice = Slice::Idle;
                if cursor_bug {
                    aproc.mailbox.retain(|pending| pending.aseq > taken_upto);
                    aproc.mailbox_upto = taken_upto;
                }
                if aproc.failed_in_a_row >= self.config.max_attempts {
                    self.hold(now, apid, HeldReason::AttemptsExhausted, Signal::None);
                } else {
                    // The retry is a new slice, with the messages pending then.
                    self.refresh(apid);
                }
            }
            ModelOutcome::Completed(completion) => {
                self.commit(now, apid, tenant, attempt_aseq, taken_upto, completion);
            }
        }
    }

    /// State 6: the turn's record group. `Turn`, then for each tool call its `Verdict` and
    /// `Intent`, then spawns, then an exit. The cursor advance and the budget settlement
    /// are fields of the `Turn`, so they cannot commit without it.
    fn commit(
        &mut self,
        now: Nanos,
        apid: Apid,
        tenant: u32,
        attempt_aseq: u64,
        taken_upto: u64,
        completion: Completion,
    ) {
        // Bodies first: a blob comes before the group that points at it.
        let output = self.body(tenant, completion.output);
        let mut tools = Vec::new();
        for call in &completion.calls {
            if let Call::Tool { tool, class, args } = call {
                let hash = keys::args_hash(tool, args);
                let body = self.body(tenant, args.clone());
                tools.push((tool.clone(), *class, args.clone(), hash, body));
            }
        }
        let first = self.staged.len();
        let head = self.head(apid, now);
        let turn_aseq = head.aseq;
        let timers: Vec<TimerOp> = completion
            .calls
            .iter()
            .enumerate()
            .filter_map(|(index, call)| match call {
                // The kernel names the timer, so an id is never used twice by one aproc.
                Call::Sleep { nanos } => Some(TimerOp {
                    timer: turn_aseq << 16 | index as u64,
                    at: now.0.saturating_add(*nanos).max(1),
                }),
                _ => None,
            })
            .collect();
        let calls = u16::try_from(completion.calls.len()).unwrap_or(u16::MAX);
        let turn = Turn {
            head,
            attempt_aseq,
            model: completion.model,
            stop: completion.stop,
            usage: completion.usage,
            cost: 0,
            price_table: 0,
            prompt_hash: [0; 32],
            api_version: Text::default(),
            betas: Text::default(),
            mailbox_upto: taken_upto,
            taint: Taint::public(),
            policy: 0,
            calls,
            timers,
            duration_ms: completion.duration_ms,
            output,
        };
        let turn_sseq = self.stage(tenant, Payload::Turn(turn));
        let mut sends = Vec::new();
        let mut tools = tools.into_iter();
        let mut exits = false;
        let mut spawned = Vec::new();
        for (index, call) in completion.calls.iter().enumerate() {
            let index = u16::try_from(index).unwrap_or(u16::MAX);
            match call {
                Call::Tool { .. } => {
                    let Some((tool, class, args, args_hash, body)) = tools.next() else { continue };
                    let verdict = Verdict {
                        head: self.head(apid, now),
                        turn_aseq,
                        call: index,
                        action: Syscall::ToolCall,
                        outcome: Outcome::Allow,
                        reason: HeldReason::None,
                        bundle: 0,
                        entities: 0,
                        policies: Vec::new(),
                        caps: Vec::new(),
                        args_hash,
                        taint_hash: [0; 16],
                        budget_tokens: self.table.get(&apid).map_or(0, |a| a.budget_tokens),
                        budget_micros: 0,
                    };
                    self.stage(tenant, Payload::Verdict(verdict));
                    let key = keys::effect_key(
                        apid,
                        self.config.owner_epoch,
                        turn_sseq,
                        index,
                        &args_hash,
                    );
                    let intent = Intent {
                        head: self.head(apid, now),
                        turn_sseq,
                        call: index,
                        key,
                        action: Syscall::ToolCall,
                        class,
                        tool: Text::new(tool.clone()).unwrap_or_default(),
                        args_hash,
                        send_deadline: 0,
                        settle_window: 0,
                        key_window: 0,
                        cache: None,
                        args: body,
                    };
                    self.stage(tenant, Payload::Intent(intent));
                    sends.push(Outbound::ToolSend { apid, key, tool, class, args, send: 1 });
                }
                Call::Spawn { budget_tokens } => {
                    let left = self.table.get(&apid).map_or(0, |a| a.budget_tokens);
                    let grant = (*budget_tokens).min(left);
                    let Some(child) = self.allocate(apid.slot().wrapping_add(index)) else {
                        continue;
                    };
                    let spawn = Spawn {
                        head: self.head(apid, now),
                        child,
                        index,
                        budget_tokens: grant,
                        budget_micros: 0,
                    };
                    self.stage(tenant, Payload::Spawn(spawn));
                    let class = self.table.get(&apid).map_or(SchedClass::Bg, |a| a.class);
                    let create = Create {
                        head: self.head(child, now),
                        key: keys::child_create_key(child),
                        body_hash: [0; 16],
                        agent: Text::default(),
                        agent_version: 0,
                        parent: Some(apid),
                        class,
                        durability: Durability::Local,
                        subject: Vec::new(),
                        taint: Taint::public(),
                        budget_tokens: grant,
                        budget_micros: 0,
                    };
                    self.stage(tenant, Payload::Create(create));
                    // The child's first message, so that it runs.
                    let first_message = Incoming {
                        msg_id: keys::child_create_key(child),
                        source: MsgSource::Aproc,
                        sender: Some(apid),
                        tokens: 16,
                        body: Vec::new(),
                    };
                    self.append(now, child, tenant, first_message);
                    spawned.push(child);
                }
                Call::Exit => exits = true,
                Call::Sleep { .. } => {}
            }
        }
        self.link(first);
        self.stats.turns += 1;
        let unlogged = self.planted(Planted::UnloggedMutation);
        if let Some(aproc) = self.table.get_mut(&apid) {
            aproc.slice = Slice::CommitStaged;
            if unlogged {
                aproc.turns += 1;
            }
        }
        // 7 Dispatch and 8 Yield happen when the group is durable.
        self.defer(Outbound::TurnCommitted { apid, aseq: turn_aseq });
        for send in sends {
            self.defer(send);
        }
        self.after.push(After::SliceDone { apid });
        for child in spawned {
            self.wake(child);
        }
        if exits {
            self.exit(now, apid, Signal::None);
        }
    }

    /// A tool answered. The `Result` and the message that wakes the aproc are one record
    /// group (ADR-0008 D1).
    pub fn tool_done(&mut self, now: Nanos, apid: Apid, key: Hash16, outcome: ToolOutcome) {
        match self.touch(now, apid) {
            Touch::Hot => self.tool_hot(now, apid, key, outcome),
            Touch::Reading => {
                self.arrivals.entry(apid).or_default().push(Arrival::Tool(key, outcome));
            }
            Touch::Unknown => self.stats.gate_drops += 1,
        }
    }

    fn tool_hot(&mut self, now: Nanos, apid: Apid, key: Hash16, outcome: ToolOutcome) {
        // The gate: the effect must be open on an aproc that still runs.
        let open =
            self.table.get(&apid).filter(|aproc| aproc.state != AprocState::Exited).and_then(
                |aproc| {
                    aproc.effects.get(&key).filter(|effect| !effect.in_doubt).map(|_| aproc.tenant)
                },
            );
        let Some(tenant) = open else {
            self.stats.gate_drops += 1;
            return;
        };
        let tokens = u32::try_from(outcome.output.len() / 4).unwrap_or(u32::MAX).max(1);
        let output = self.body(tenant, outcome.output);
        let first = self.staged.len();
        let result = ResultRecord {
            head: self.head(apid, now),
            key,
            status: outcome.status,
            code: outcome.code,
            cache: None,
            taint: Taint::public(),
            cost: 0,
            output,
        };
        self.stage(tenant, Payload::Result(result));
        let wake = Incoming {
            msg_id: key,
            source: MsgSource::Effect,
            sender: None,
            tokens,
            body: Vec::new(),
        };
        self.append(now, apid, tenant, wake);
        self.link(first);
        self.wake(apid);
    }

    // ----- the log -----

    /// Seals the records staged since the last call into one batch. `None` when nothing is
    /// staged. Every record of the batch gets the log time `now`.
    pub fn seal(&mut self, now: Nanos) -> Option<SealedBatch> {
        if self.staged.is_empty() || self.failed {
            return None;
        }
        let mut writer = BatchWriter::new(self.next_sseq, self.prev_hash, self.config.key_id);
        let owner_epoch = u64::from(self.config.owner_epoch);
        for mut staged in std::mem::take(&mut self.staged) {
            if let Some(head) = staged.payload.head_mut() {
                head.time = now.0;
            }
            let kind = staged.payload.record_type();
            let pushed = staged.payload.encode().and_then(|plain| {
                let stored = if kind.is_sealed() {
                    let context = SealContext {
                        key_id: self.config.key_id,
                        shard: self.shard,
                        owner_epoch,
                        boot: self.config.boot,
                        tenant: staged.tenant,
                        sseq: writer.next_sseq()?,
                        part: 0,
                        type_field: kind.tag(),
                        ver: PAYLOAD_V1,
                    };
                    seal(&tenant_key(&self.config.generation_key, staged.tenant), &context, &plain)
                } else {
                    plain
                };
                writer.push(kind, PAYLOAD_V1, staged.tenant, &stored)
            });
            if pushed.is_err() {
                // A record that cannot be written would leave memory ahead of the log.
                self.failed = true;
                return None;
            }
        }
        let count = u64::from(writer.count());
        let bytes = writer.finish();
        let sseq_last = self.next_sseq + count - 1;
        match BatchView::parse(&bytes) {
            Ok(view) => self.prev_hash = view.chain_hash(self.shard, owner_epoch),
            Err(_) => {
                self.failed = true;
                return None;
            }
        }
        self.next_sseq = sseq_last + 1;
        self.blobs.clear();
        self.waiting.push_back((sseq_last, std::mem::take(&mut self.after)));
        self.stats.batches += 1;
        Some(SealedBatch { shard: self.shard, owner_epoch, bytes, sseq_last })
    }

    /// Everything up to `sseq` is durable: release what waited for it.
    pub fn on_durable(&mut self, sseq: u64) {
        self.durable = self.durable.max(sseq);
        while self.waiting.front().is_some_and(|(last, _)| *last <= sseq) {
            let Some((_, afters)) = self.waiting.pop_front() else { break };
            for after in afters {
                match after {
                    After::Out(outbound) => self.out.push(outbound),
                    After::Calling { apid, attempt_aseq } => {
                        if let Some(aproc) = self.table.get_mut(&apid)
                            && let Slice::AttemptStaged { attempt_aseq: staged, taken_upto } =
                                aproc.slice
                            && staged == attempt_aseq
                        {
                            aproc.slice = Slice::Calling { attempt_aseq, taken_upto };
                        }
                    }
                    After::SliceDone { apid } => {
                        if let Some(aproc) = self.table.get_mut(&apid)
                            && aproc.slice == Slice::CommitStaged
                        {
                            aproc.slice = Slice::Idle;
                        }
                        self.refresh(apid);
                    }
                }
            }
        }
    }

    /// Takes what was released since the last call.
    pub fn take_outbound(&mut self) -> Vec<Outbound> {
        let out = std::mem::take(&mut self.out);
        #[cfg(feature = "canary")]
        if self.planted(Planted::RandomOrder) {
            // The planted bug: iteration order of a map whose hasher has a random key.
            let shuffled: std::collections::HashMap<usize, Outbound> =
                out.into_iter().enumerate().collect();
            return shuffled.into_values().collect();
        }
        out
    }

    // ----- recovery -----

    fn close_what_the_crash_left_open(&mut self, now: Nanos) {
        let apids: Vec<Apid> = self.table.keys().copied().collect();
        for apid in apids {
            let Some(aproc) = self.table.get(&apid) else { continue };
            if aproc.state == AprocState::Exited {
                continue;
            }
            let tenant = aproc.tenant;
            let open = aproc.open_attempt.clone();
            let effects: Vec<(Hash16, OpenEffect)> = aproc
                .effects
                .iter()
                .filter(|(_, effect)| !effect.in_doubt)
                .map(|(key, effect)| (*key, effect.clone()))
                .collect();
            // A call with no answer: the provider may have billed all of it.
            if let Some(open) = open {
                let failed = AttemptFailed {
                    head: self.head(apid, now),
                    attempt_aseq: open.aseq,
                    reason: FailReason::Crashed,
                    status: 0,
                    usage_reported: false,
                    usage: Usage {
                        input: saturate(open.reserved),
                        output: 0,
                        cache_read: 0,
                        cache_write: 0,
                    },
                    cost: 0,
                };
                self.stage(tenant, Payload::AttemptFailed(failed));
                self.stats.crashed_attempts += 1;
                let exhausted = self
                    .table
                    .get(&apid)
                    .is_some_and(|a| a.failed_in_a_row >= self.config.max_attempts);
                if exhausted {
                    self.hold(now, apid, HeldReason::AttemptsExhausted, Signal::None);
                }
            }
            // An effect with no result: it may or may not have been sent.
            let mut doubt = false;
            for (key, effect) in effects {
                if matches!(effect.class, EffectClass::Pure | EffectClass::Idempotent) {
                    let send = effect.sends.saturating_add(1);
                    let again = EffectAttempt {
                        head: self.head(apid, now),
                        key,
                        attempt: send,
                        kind: SendKind::Resend,
                        send_deadline: 0,
                    };
                    self.stage(tenant, Payload::EffectAttempt(again));
                    self.stats.resends += 1;
                    self.defer(Outbound::ToolSend {
                        apid,
                        key,
                        tool: effect.tool,
                        class: effect.class,
                        args: effect.args,
                        send,
                    });
                } else {
                    let record =
                        InDoubt { head: self.head(apid, now), key, reason: DoubtReason::Transport };
                    self.stage(tenant, Payload::InDoubt(record));
                    doubt = true;
                }
            }
            let held = self.table.get(&apid).is_some_and(|a| a.state == AprocState::Held);
            if doubt && !held {
                self.hold(now, apid, HeldReason::InDoubt, Signal::None);
            }
            self.refresh(apid);
        }
        // A child can exit while its parent's record is on its way from disk. A crash then
        // loses the notice, which was still waiting. Its id is a function of the child, so
        // writing it here appends it once.
        let exited: Vec<(Apid, Apid)> = self
            .table
            .values()
            .filter(|aproc| aproc.state == AprocState::Exited)
            .filter_map(|aproc| aproc.parent.map(|parent| (parent, aproc.apid)))
            .collect();
        for (parent, child) in exited {
            self.child_exit_hot(now, parent, child);
        }
    }

    // ----- reading -----

    /// One aproc, when it is in memory. See [`Kernel::is_parked`].
    #[must_use]
    pub fn aproc(&self, apid: Apid) -> Option<&Aproc> {
        self.table.get(&apid)
    }

    /// The aprocs in memory, in id order. [`Kernel::snapshot`] has the parked ones too.
    pub fn aprocs(&self) -> impl Iterator<Item = &Aproc> {
        self.table.values()
    }

    /// The counters.
    #[must_use]
    pub fn stats(&self) -> KernelStats {
        self.stats
    }

    /// Whether the kernel stopped because a record could not be written.
    #[must_use]
    pub fn failed(&self) -> bool {
        self.failed
    }

    /// Whether the kernel has work the loop cannot see: records to seal, or aprocs to run.
    #[must_use]
    pub fn has_work(&self) -> bool {
        !self.staged.is_empty() || !self.sched.is_empty()
    }

    /// Whether nothing is staged, waiting for the disk, queued to run, or mid-slice.
    #[must_use]
    pub fn settled(&self) -> bool {
        self.staged.is_empty()
            && self.waiting.is_empty()
            && self.out.is_empty()
            && self.sched.is_empty()
            && self.arrivals.is_empty()
            && self.parked.values().all(|parked| !parked.reading)
            && self.table.values().all(|aproc| aproc.slice == Slice::Idle)
    }

    /// A hash of the state the log defines: every aproc's durable fields, in id order,
    /// parked or not. What lives only in memory (the slice in progress, the run queues, who
    /// is parked) is left out, so a kernel and its recovery from the same log hash the same
    /// (oracle O7).
    #[must_use]
    pub fn state_hash(&self) -> u64 {
        let mut hash = Fnv::new();
        for aproc in &self.snapshot() {
            hash.bytes(&aproc.apid.to_bytes());
            let lifecycle = match aproc.state {
                AprocState::Held => 1,
                AprocState::Exited => 2,
                AprocState::Moving => 3,
                _ => 0,
            };
            for value in [
                u64::from(aproc.tenant),
                lifecycle,
                u64::from(aproc.held.code()),
                aproc.aseq,
                aproc.head_sseq,
                aproc.mailbox_upto,
                aproc.mailbox.len() as u64,
                aproc.budget_tokens,
                aproc.spent_tokens,
                u64::from(aproc.failed_in_a_row),
                aproc.turns,
                u64::from(aproc.children),
                aproc.open_attempt.as_ref().map_or(0, |open| open.aseq),
                aproc.effects.len() as u64,
            ] {
                hash.u64(value);
            }
            for pending in &aproc.mailbox {
                hash.u64(pending.aseq);
            }
            for (key, effect) in &aproc.effects {
                hash.bytes(key);
                hash.u64(u64::from(effect.sends) << 1 | u64::from(effect.in_doubt));
            }
            for (timer, at) in &aproc.timers {
                hash.u64(*timer);
                hash.u64(*at);
            }
        }
        hash.u64(self.next_sseq);
        hash.bytes(&self.prev_hash);
        hash.0
    }
}

fn settle(aproc: &mut Aproc, used: u64) {
    if let Some(open) = aproc.open_attempt.take() {
        aproc.budget_tokens =
            aproc.budget_tokens.saturating_add(open.reserved.saturating_sub(used));
    }
    aproc.spent_tokens = aproc.spent_tokens.saturating_add(used);
}

fn saturate(value: u64) -> u32 {
    u32::try_from(value).unwrap_or(u32::MAX)
}

fn timer_of(msg_id: &Hash16) -> u64 {
    let mut low = [0; 8];
    low.copy_from_slice(&msg_id[..8]);
    u64::from_le_bytes(low)
}

/// FNV-1a, so the state hash needs no hasher with a random key.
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
