//! The payloads of the 26 record types (`docs/interfaces-m0.md` §7).
//!
//! A payload is what sits inside a record's seal. Every payload here is version 1. A change
//! to one is a new version of that record, never an edit of this one.

use crate::apid::Apid;
use crate::batch::Hash32;
use crate::body::Body;
use crate::codec::{DecodeError, EncodeError, Reader, Writer};
use crate::record::RecordType;
use crate::wire::{
    AprocState, DeadReason, Decision, DoubtReason, Durability, EffectClass, EvidenceKind,
    FailReason, Hash16, HeldReason, MsgSource, Outcome, ResultStatus, SchedClass, SendKind, Signal,
    SnapshotKind, StopReason, Syscall, Taint, Text, Wire,
};

/// The payload version this module reads and writes, for every record type.
pub const PAYLOAD_V1: u8 = 1;
/// The `call` of a verdict that belongs to no tool call, such as one for `model.complete`.
pub const NO_CALL: u16 = u16::MAX;

/// The flag byte of a [`Head`]. Version 1 defines one flag, and refuses any other bit.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct Flags(u8);

impl Flags {
    /// No flag.
    pub const NONE: Flags = Flags(0);
    /// The next record of the batch belongs to the same record group.
    pub const GROUP_NEXT: Flags = Flags(1);

    /// The byte in the log.
    #[must_use]
    pub const fn bits(self) -> u8 {
        self.0
    }
}

impl Wire for Flags {
    fn encode(&self, out: &mut Writer) -> core::result::Result<(), EncodeError> {
        out.u8(self.0);
        Ok(())
    }

    fn decode(input: &mut Reader<'_>) -> core::result::Result<Self, DecodeError> {
        match input.u8()? {
            bits @ (0 | 1) => Ok(Flags(bits)),
            _ => Err(DecodeError::Invalid("record flags")),
        }
    }
}

/// Declares a group of fields with a fixed order: a struct, and its byte form.
macro_rules! fields {
    ($(#[$meta:meta])* $name:ident { $($(#[$fmeta:meta])* $field:ident: $ty:ty),* $(,)? }) => {
        $(#[$meta])*
        #[derive(Clone, Debug, PartialEq, Eq)]
        pub struct $name {
            $($(#[$fmeta])* pub $field: $ty),*
        }

        impl Wire for $name {
            fn encode(&self, out: &mut Writer) -> core::result::Result<(), EncodeError> {
                $(self.$field.encode(out)?;)*
                Ok(())
            }

            fn decode(input: &mut Reader<'_>) -> core::result::Result<Self, DecodeError> {
                Ok($name { $($field: Wire::decode(input)?),* })
            }
        }

        #[cfg(test)]
        impl tests::Sample for $name {
            fn sample(r: &mut tests::Gen) -> Self {
                $name { $($field: tests::Sample::sample(r)),* }
            }
        }
    };
}

fields! {
    /// What every record of an aproc starts with.
    Head {
        /// The aproc the record belongs to.
        apid: Apid,
        /// The record's position in its aproc: 1 for the `Create`, then no gap. Assigned at
        /// seal with `sseq`, final at commit. It names client event ids.
        aseq: u64,
        /// Log time: the owner's clock when the batch was sealed, in nanoseconds since the
        /// Unix epoch. The same for every record of a batch.
        time: u64,
        /// [`Flags::GROUP_NEXT`], or none.
        flags: Flags,
    }
}

impl Head {
    /// Whether the next record of the batch belongs to the same record group.
    #[must_use]
    pub const fn group_continues(&self) -> bool {
        self.flags.bits() & Flags::GROUP_NEXT.bits() != 0
    }
}

fields! {
    /// Tokens a provider billed for one call.
    Usage {
        /// Input tokens that were not read from a cache.
        input: u32,
        /// Output tokens.
        output: u32,
        /// Input tokens read from a cache.
        cache_read: u32,
        /// Input tokens written to a cache.
        cache_write: u32,
    }
}

fields! {
    /// One timer a turn set or cancelled.
    TimerOp {
        /// The timer's id, unique within its aproc.
        timer: u64,
        /// When it fires, in log time. 0 cancels the timer.
        at: u64,
    }
}

fields! {
    /// Creates an aproc. Its `aseq` is 1.
    Create {
        /// The record's head.
        head: Head,
        /// The hash of the request's idempotency key. For a child, of its derived apid.
        key: Hash16,
        /// The hash of the request's body: the same key with another body is refused.
        body_hash: Hash16,
        /// The agent's name.
        agent: Text,
        /// The agent's deployed version.
        agent_version: u32,
        /// The aproc that spawned this one.
        parent: Option<Apid>,
        /// The scheduling class.
        class: SchedClass,
        /// The durability class.
        durability: Durability,
        /// The chain of principals that created the aproc, as the edge verified it.
        subject: Vec<u8>,
        /// The labels the aproc starts with.
        taint: Taint,
        /// The token budget.
        budget_tokens: u64,
        /// The money budget, in millionths of a US dollar.
        budget_micros: u64,
    }
}

fields! {
    /// A message appended to an aproc's mailbox.
    Msg {
        /// The record's head.
        head: Head,
        /// The message's id: what the mailbox removes duplicates by.
        msg_id: Hash16,
        /// The hash of the body: the same id with another body is refused.
        body_hash: Hash16,
        /// Where the message came from.
        source: MsgSource,
        /// The aproc that sent it, for [`MsgSource::Aproc`] and [`MsgSource::Child`].
        sender: Option<Apid>,
        /// The sender's labels.
        taint: Taint,
        /// The estimated input tokens, which the slice's batch cap counts.
        tokens: u32,
        /// The message.
        body: Body,
    }
}

fields! {
    /// Committed before a model call, so the spend is on record if the call is lost.
    Attempt {
        /// The record's head. Its `aseq` is the attempt's id.
        head: Head,
        /// The number of this try within its slice, from 1.
        attempt: u16,
        /// The model asked for.
        model: Text,
        /// The estimated input tokens.
        est_input_tokens: u32,
        /// The output tokens reserved: the call's `max_tokens`.
        max_output_tokens: u32,
        /// The estimated cost charged to the budget, in millionths of a US dollar.
        est_cost: u64,
    }
}

fields! {
    /// A model call that produced no turn.
    AttemptFailed {
        /// The record's head.
        head: Head,
        /// The `aseq` of the [`Attempt`] this closes.
        attempt_aseq: u64,
        /// Why the call failed.
        reason: FailReason,
        /// The provider's HTTP status, or 0.
        status: u16,
        /// Whether `usage` is what the provider reported. If not, it is the full estimate.
        usage_reported: bool,
        /// The tokens billed.
        usage: Usage,
        /// The cost settled against the budget, in millionths of a US dollar.
        cost: u64,
    }
}

fields! {
    /// One committed model completion. The first record of the turn's record group.
    Turn {
        /// The record's head.
        head: Head,
        /// The `aseq` of the [`Attempt`] that produced it.
        attempt_aseq: u64,
        /// The model that answered.
        model: Text,
        /// Why the model stopped.
        stop: StopReason,
        /// The tokens billed.
        usage: Usage,
        /// The cost settled against the budget, in millionths of a US dollar. With `usage`
        /// this is the budget settlement: it replaces the attempt's estimate.
        cost: u64,
        /// The version of the price table that priced it.
        price_table: u32,
        /// BLAKE3 of the request as sent to the provider, before credentials were added.
        prompt_hash: Hash32,
        /// The provider API version.
        api_version: Text,
        /// The provider beta flags, as sent.
        betas: Text,
        /// The mailbox cursor after this turn: the `aseq` of the last message it consumed.
        mailbox_upto: u64,
        /// The aproc's labels after this turn.
        taint: Taint,
        /// The policy bundle version that allowed this turn's pure reads.
        policy: u32,
        /// The number of tool calls the model proposed.
        calls: u16,
        /// The timers this turn set or cancelled.
        timers: Vec<TimerOp>,
        /// How long the call took, in milliseconds.
        duration_ms: u32,
        /// The model's output.
        output: Body,
    }
}

fields! {
    /// One policy decision.
    Verdict {
        /// The record's head.
        head: Head,
        /// The `aseq` of the turn that proposed the call, or 0.
        turn_aseq: u64,
        /// The call's index in that turn, or [`NO_CALL`].
        call: u16,
        /// The syscall that was checked.
        action: Syscall,
        /// The decision.
        outcome: Outcome,
        /// Why the call is held, for [`Outcome::Held`].
        reason: HeldReason,
        /// The policy bundle version.
        bundle: u32,
        /// The entity store version.
        entities: u32,
        /// The ids of the policies that matched, ascending.
        policies: Vec<u32>,
        /// The ids of the capability entries the call used, ascending.
        caps: Vec<u64>,
        /// The hash of the tool and its canonical arguments.
        args_hash: Hash16,
        /// The hash of the taint the check saw.
        taint_hash: Hash16,
        /// The token budget left when the check ran.
        budget_tokens: u64,
        /// The money budget left when the check ran, in millionths of a US dollar.
        budget_micros: u64,
    }
}

fields! {
    /// The durable decision to perform one effect, committed before its first send.
    Intent {
        /// The record's head.
        head: Head,
        /// The `sseq` of the turn that proposed the call.
        turn_sseq: u64,
        /// The call's index in that turn.
        call: u16,
        /// The effect's idempotency key (ADR-0008 D4). Computed once, never recomputed. It
        /// is also the effect's id in the API.
        key: Hash16,
        /// The syscall.
        action: Syscall,
        /// The effect's resolved class. Recovery uses this, not the current declaration.
        class: EffectClass,
        /// The tool's name.
        tool: Text,
        /// The hash of the tool and its canonical arguments: what an approval binds to.
        args_hash: Hash16,
        /// No send of this intent may start after this log time.
        send_deadline: u64,
        /// How long the downstream may take to act on a request already sent, in
        /// nanoseconds.
        settle_window: u64,
        /// How long the downstream remembers keys, in nanoseconds.
        key_window: u64,
        /// For a result served from the cache, the `sseq` of the cached `Result`.
        cache: Option<u64>,
        /// The arguments.
        args: Body,
    }
}

fields! {
    /// Committed before every send of an effect after the first.
    EffectAttempt {
        /// The record's head.
        head: Head,
        /// The intent's key.
        key: Hash16,
        /// The number of this send, from 2.
        attempt: u16,
        /// What the send is for.
        kind: SendKind,
        /// This send may not start after this log time.
        send_deadline: u64,
    }
}

fields! {
    /// An effect's outcome is unknown, and nothing will send it again automatically.
    InDoubt {
        /// The record's head.
        head: Head,
        /// The intent's key.
        key: Hash16,
        /// Why the outcome is unknown.
        reason: DoubtReason,
    }
}

fields! {
    /// A person's decision about a call: the outcome of an in-doubt effect, or the approval
    /// of a held call. The first one committed wins.
    Resolution {
        /// The record's head.
        head: Head,
        /// The intent's key. For a held call that has no intent yet, the key it will get.
        key: Hash16,
        /// The decision.
        outcome: Decision,
        /// The arguments hash the decision binds to.
        args_hash: Hash16,
        /// The taint hash the decision binds to.
        taint_hash: Hash16,
        /// Who decided, as the edge verified it.
        by: Vec<u8>,
        /// The evidence, for [`Decision::Done`].
        evidence: Body,
    }
}

fields! {
    /// A late outcome, a status reply or a person's note, kept with its intent.
    Evidence {
        /// The record's head.
        head: Head,
        /// The intent's key.
        key: Hash16,
        /// What the evidence is.
        kind: EvidenceKind,
        /// Who added it, for a person's note.
        by: Vec<u8>,
        /// The evidence's labels.
        taint: Taint,
        /// The evidence.
        body: Body,
    }
}

fields! {
    /// The one recorded outcome of an intent. It commits in one record group with the
    /// message that wakes the aproc.
    Result {
        /// The record's head.
        head: Head,
        /// The intent's key.
        key: Hash16,
        /// How the effect ended.
        status: ResultStatus,
        /// The tool's own status, such as an HTTP status.
        code: u32,
        /// For a result served from the cache, the `sseq` of the cached `Result`.
        cache: Option<u64>,
        /// The output's labels.
        taint: Taint,
        /// The cost settled against the budget, in millionths of a US dollar.
        cost: u64,
        /// The output.
        output: Body,
    }
}

fields! {
    /// Adds an entry to an aproc's capability table (ADR-0009 D3).
    CapGrant {
        /// The record's head.
        head: Head,
        /// The entry's id.
        cap: u64,
        /// The entry this one derives from, or 0 for a root.
        parent: u64,
        /// One syscall's name, or the name of a set of syscalls.
        action: Text,
        /// The resource: an exact id, or a prefix.
        resource: Text,
        /// Whether `resource` is a prefix.
        resource_is_prefix: bool,
        /// The finite constraints, in the canonical form M2 defines.
        constraints: Vec<u8>,
        /// When the entry expires, in log time. 0 never expires.
        expires_at: u64,
    }
}

fields! {
    /// Deletes a capability entry and, through parent links, every entry derived from it.
    CapRevoke {
        /// The record's head.
        head: Head,
        /// The entry's id.
        cap: u64,
        /// Who revoked it.
        by: Vec<u8>,
    }
}

fields! {
    /// A summary that replaces older history in the assembled context. The log keeps the
    /// history.
    Compact {
        /// The record's head.
        head: Head,
        /// The summary stands for the aproc's records up to this `aseq`.
        upto: u64,
        /// The `aseq` of the turn that wrote the summary, or 0.
        turn_aseq: u64,
        /// The union of the labels of what it summarises.
        taint: Taint,
        /// The summary.
        summary: Body,
    }
}

fields! {
    /// In the parent's log: the parent created a child.
    Spawn {
        /// The record's head.
        head: Head,
        /// The child.
        child: Apid,
        /// The index of this spawn within its turn.
        index: u16,
        /// The token budget given to the child, taken from the parent's.
        budget_tokens: u64,
        /// The money budget given to the child, in millionths of a US dollar.
        budget_micros: u64,
    }
}

fields! {
    /// In the fork's own log, as its first record after `Create`: where it branched from.
    /// A fork never writes to its parent's log.
    Fork {
        /// The record's head.
        head: Head,
        /// The aproc it was forked from.
        from: Apid,
        /// The fork shares the parent's records up to this `aseq`.
        at: u64,
        /// Whether the fork may send real effects. If not, stubs answer.
        live_effects: bool,
    }
}

fields! {
    /// A snapshot the aproc owns.
    Snapshot {
        /// The record's head.
        head: Head,
        /// The snapshot's id.
        snapshot: Hash16,
        /// What it holds.
        kind: SnapshotKind,
        /// Its size in bytes.
        size: u64,
        /// The manifest, in the form M3 defines.
        manifest: Body,
    }
}

fields! {
    /// A lifecycle change that is a decision: held, released, exited, or moving. Changes
    /// that follow from other records are not logged.
    State {
        /// The record's head.
        head: Head,
        /// The state before.
        from: AprocState,
        /// The state after.
        to: AprocState,
        /// Why, for a change to [`AprocState::Held`].
        reason: HeldReason,
        /// The signal that caused the change.
        signal: Signal,
        /// The hash of the signal request's idempotency key.
        key: Option<Hash16>,
        /// Who sent the signal.
        by: Vec<u8>,
        /// A note: an exit value, or a reason in words.
        detail: Body,
    }
}

fields! {
    /// On the old slot after a move between groups: where the aproc went.
    Moved {
        /// The record's head.
        head: Head,
        /// The aproc's new id.
        to: Apid,
        /// The last `aseq` under the old id.
        last_old_aseq: u64,
        /// The first `aseq` under the new id.
        first_new_aseq: u64,
    }
}

/// A body too large to sit inline. The payload is the body's bytes and nothing else. A
/// blob belongs to no aproc, and comes before the record group that points at it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Blob {
    /// The body.
    pub bytes: Vec<u8>,
}

impl Wire for Blob {
    fn encode(&self, out: &mut Writer) -> core::result::Result<(), EncodeError> {
        out.raw(&self.bytes);
        Ok(())
    }

    fn decode(input: &mut Reader<'_>) -> core::result::Result<Self, DecodeError> {
        Ok(Blob { bytes: input.raw(input.remaining())?.to_vec() })
    }
}

fields! {
    /// A gate-mode request, stored as references to content-addressed segments.
    PrefixRef {
        /// The record's head.
        head: Head,
        /// The `aseq` of the [`Attempt`] that sent the request.
        attempt_aseq: u64,
        /// BLAKE3 of each segment, in request order.
        segments: Vec<Hash32>,
    }
}

fields! {
    /// A member's durable promise to refuse older epochs. Plaintext.
    Fence {
        /// The shard.
        shard: u32,
        /// The member refuses every epoch below this one.
        owner_epoch: u64,
    }
}

fields! {
    /// The start of a new owner's epoch, after the tail it adopted. Plaintext.
    EpochStart {
        /// The new epoch.
        owner_epoch: u64,
        /// The last `sseq` of the adopted tail.
        sseq: u64,
        /// The chain hash of the adopted tail's last batch.
        prev_hash: Hash32,
    }
}

fields! {
    /// A member drops a superseded suffix of a shard. The batches stay in the cell log, and
    /// replay skips them. Plaintext.
    Truncate {
        /// The shard.
        shard: u32,
        /// Batches of an older epoch past this `sseq` are skipped.
        after_sseq: u64,
        /// The epoch that superseded them.
        owner_epoch: u64,
    }
}

fields! {
    /// A message that will never be consumed.
    DeadLetter {
        /// The record's head. Its apid is the aproc the message was for.
        head: Head,
        /// The message's id.
        msg_id: Hash16,
        /// The hash of the body.
        body_hash: Hash16,
        /// Where the message came from.
        source: MsgSource,
        /// The aproc that sent it.
        sender: Option<Apid>,
        /// Why it was never consumed.
        reason: DeadReason,
        /// The sender's labels.
        taint: Taint,
        /// The message.
        body: Body,
    }
}

/// Declares [`Payload`] from the list of record types.
macro_rules! payloads {
    (aproc: [$($aproc:ident),* $(,)?], other: [$($other:ident),* $(,)?]) => {
        /// The payload of one record, of any type.
        #[derive(Clone, Debug, PartialEq, Eq)]
        pub enum Payload {
            $(
                #[doc = concat!("A [`", stringify!($aproc), "`] record.")]
                $aproc($aproc),
            )*
            $(
                #[doc = concat!("A [`", stringify!($other), "`] record.")]
                $other($other),
            )*
        }

        impl Payload {
            /// The record type.
            #[must_use]
            pub const fn record_type(&self) -> RecordType {
                match self {
                    $(Payload::$aproc(_) => RecordType::$aproc,)*
                    $(Payload::$other(_) => RecordType::$other,)*
                }
            }

            /// The head, for a record that belongs to an aproc.
            #[must_use]
            pub const fn head(&self) -> Option<&Head> {
                match self {
                    $(Payload::$aproc(record) => Some(&record.head),)*
                    $(Payload::$other(_) => None,)*
                }
            }

            /// The head, to set `aseq`, the time and the group flag at seal.
            pub const fn head_mut(&mut self) -> Option<&mut Head> {
                match self {
                    $(Payload::$aproc(record) => Some(&mut record.head),)*
                    $(Payload::$other(_) => None,)*
                }
            }

            /// The payload's bytes, before sealing.
            ///
            /// # Errors
            /// A field longer than its length prefix can express.
            pub fn encode(&self) -> core::result::Result<Vec<u8>, EncodeError> {
                let mut out = Writer::new();
                match self {
                    $(Payload::$aproc(record) => record.encode(&mut out)?,)*
                    $(Payload::$other(record) => record.encode(&mut out)?,)*
                }
                Ok(out.into_vec())
            }

            /// Reads the payload of a record of type `record` and version `ver`, after its
            /// seal was opened.
            ///
            /// # Errors
            /// A version this build does not read, a truncated payload, bytes left over,
            /// or bytes that are not the canonical form of the record.
            pub fn decode(record: RecordType, ver: u8, bytes: &[u8]) -> core::result::Result<Payload, DecodeError> {
                if ver != PAYLOAD_V1 {
                    return Err(DecodeError::UnsupportedVersion { record: record.tag(), version: ver });
                }
                let mut input = Reader::new(bytes);
                let payload = match record {
                    $(RecordType::$aproc => Payload::$aproc(Wire::decode(&mut input)?),)*
                    $(RecordType::$other => Payload::$other(Wire::decode(&mut input)?),)*
                };
                input.finish()?;
                Ok(payload)
            }
        }

        $(impl From<$aproc> for Payload {
            fn from(record: $aproc) -> Payload {
                Payload::$aproc(record)
            }
        })*
        $(impl From<$other> for Payload {
            fn from(record: $other) -> Payload {
                Payload::$other(record)
            }
        })*
    };
}

payloads! {
    aproc: [
        Create, Msg, Attempt, AttemptFailed, Turn, Verdict, Intent, EffectAttempt, InDoubt,
        Resolution, Evidence, Result, CapGrant, CapRevoke, Compact, Spawn, Fork, Snapshot,
        State, Moved, PrefixRef, DeadLetter,
    ],
    other: [Blob, Fence, EpochStart, Truncate]
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::batch::{BatchView, BatchWriter};
    use crate::body::Ref;
    use crate::seal::{KEY_BYTES, SealContext, open, seal};

    /// A small seeded generator, so a failing case names its seed.
    pub(crate) struct Gen(u64);

    impl Gen {
        pub(crate) fn new(seed: u64) -> Gen {
            Gen(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1)
        }

        pub(crate) fn next(&mut self) -> u64 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
        }

        pub(crate) fn below(&mut self, bound: u64) -> u64 {
            self.next() % bound
        }
    }

    /// A value drawn from a generator.
    pub(crate) trait Sample {
        fn sample(r: &mut Gen) -> Self;
    }

    macro_rules! sample_int {
        ($($ty:ty),*) => {$(
            impl Sample for $ty {
                fn sample(r: &mut Gen) -> Self {
                    // Small values and the extremes, as well as the whole range.
                    match r.below(4) {
                        0 => 0,
                        1 => <$ty>::MAX,
                        2 => r.below(200) as $ty,
                        _ => r.next() as $ty,
                    }
                }
            }
        )*};
    }
    sample_int!(u16, u32, u64);

    impl Sample for u8 {
        fn sample(r: &mut Gen) -> Self {
            r.next() as u8
        }
    }

    impl Sample for bool {
        fn sample(r: &mut Gen) -> Self {
            r.below(2) == 1
        }
    }

    impl<const N: usize> Sample for [u8; N] {
        fn sample(r: &mut Gen) -> Self {
            core::array::from_fn(|_| r.next() as u8)
        }
    }

    impl<T: Sample> Sample for Option<T> {
        fn sample(r: &mut Gen) -> Self {
            (r.below(2) == 1).then(|| T::sample(r))
        }
    }

    impl<T: Sample> Sample for Vec<T> {
        fn sample(r: &mut Gen) -> Self {
            (0..r.below(4)).map(|_| T::sample(r)).collect()
        }
    }

    impl Sample for Apid {
        fn sample(r: &mut Gen) -> Self {
            Apid::new(
                r.next() as u16,
                r.below(16_384) as u16,
                r.below(1 << 24) as u32,
                r.below(1 << 40),
            )
            .expect("in range")
        }
    }

    impl Sample for Text {
        fn sample(r: &mut Gen) -> Self {
            let len = r.below(14) as usize;
            let text: String = (0..len).map(|_| char::from(b'a' + r.below(26) as u8)).collect();
            Text::new(text).expect("short")
        }
    }

    impl Sample for Taint {
        fn sample(r: &mut Gen) -> Self {
            let mut spill: Vec<u32> =
                (0..r.below(3)).map(|_| 128 + r.below(1_000) as u32).collect();
            spill.sort_unstable();
            spill.dedup();
            Taint {
                secrecy: u128::from(r.next()) << 64 | u128::from(r.next()),
                untrusted: bool::sample(r),
                spill,
            }
        }
    }

    impl Sample for Body {
        fn sample(r: &mut Gen) -> Self {
            if r.below(3) == 0 {
                Body::Stored(Ref {
                    sseq: r.next(),
                    part: r.below(8) as u32,
                    offset: 0,
                    len: r.next() as u32,
                })
            } else {
                Body::Inline((0..r.below(40)).map(|_| r.next() as u8).collect())
            }
        }
    }

    impl Sample for Blob {
        fn sample(r: &mut Gen) -> Self {
            Blob { bytes: (0..r.below(300)).map(|_| r.next() as u8).collect() }
        }
    }

    impl Sample for Flags {
        fn sample(r: &mut Gen) -> Self {
            Flags(r.below(2) as u8)
        }
    }

    macro_rules! sample_codes {
        ($($ty:ty),*) => {$(
            impl Sample for $ty {
                fn sample(r: &mut Gen) -> Self {
                    <$ty>::ALL[r.below(<$ty>::ALL.len() as u64) as usize]
                }
            }
        )*};
    }
    sample_codes!(
        AprocState,
        DeadReason,
        Decision,
        DoubtReason,
        Durability,
        EffectClass,
        EvidenceKind,
        FailReason,
        HeldReason,
        MsgSource,
        Outcome,
        ResultStatus,
        SchedClass,
        SendKind,
        Signal,
        SnapshotKind,
        StopReason,
        Syscall
    );

    /// One sample of the payload of `record`.
    pub(crate) fn sample(record: RecordType, r: &mut Gen) -> Payload {
        macro_rules! pick {
            ($($name:ident),*) => {
                match record {
                    $(RecordType::$name => Payload::$name(Sample::sample(r)),)*
                }
            };
        }
        pick!(
            Create,
            Msg,
            Attempt,
            AttemptFailed,
            Turn,
            Verdict,
            Intent,
            EffectAttempt,
            InDoubt,
            Resolution,
            Evidence,
            Result,
            CapGrant,
            CapRevoke,
            Compact,
            Spawn,
            Fork,
            Snapshot,
            State,
            Moved,
            Blob,
            PrefixRef,
            Fence,
            EpochStart,
            Truncate,
            DeadLetter
        )
    }

    #[test]
    fn every_record_type_round_trips() {
        for &record in RecordType::ALL.iter() {
            for seed in 0..300 {
                let payload = sample(record, &mut Gen::new(seed));
                assert_eq!(payload.record_type(), record);
                assert_eq!(
                    payload.head().is_some(),
                    !matches!(
                        record,
                        RecordType::Blob
                            | RecordType::Fence
                            | RecordType::EpochStart
                            | RecordType::Truncate
                    )
                );
                let bytes = payload.encode().expect("samples are in range");
                let back = Payload::decode(record, PAYLOAD_V1, &bytes);
                assert_eq!(back.as_ref(), Ok(&payload), "{} seed {seed}", record.name());
            }
        }
    }

    #[test]
    fn a_cut_or_a_stray_byte_is_refused() {
        for &record in RecordType::ALL.iter() {
            // A blob is raw bytes: any length is a blob.
            if record == RecordType::Blob {
                continue;
            }
            for seed in 0..40 {
                let mut bytes = sample(record, &mut Gen::new(seed)).encode().expect("in range");
                for cut in 0..bytes.len() {
                    assert!(
                        Payload::decode(record, PAYLOAD_V1, &bytes[..cut]).is_err(),
                        "{} seed {seed} cut at {cut}",
                        record.name()
                    );
                }
                bytes.push(0);
                assert_eq!(
                    Payload::decode(record, PAYLOAD_V1, &bytes),
                    Err(DecodeError::TrailingBytes)
                );
            }
        }
    }

    #[test]
    fn another_version_is_refused() {
        let bytes = sample(RecordType::Spawn, &mut Gen::new(1)).encode().expect("in range");
        assert_eq!(
            Payload::decode(RecordType::Spawn, 2, &bytes),
            Err(DecodeError::UnsupportedVersion { record: RecordType::Spawn.tag(), version: 2 })
        );
    }

    #[test]
    fn values_outside_the_canonical_form_are_refused() {
        let decode = |record, bytes: &[u8]| Payload::decode(record, PAYLOAD_V1, bytes);
        let head = Head {
            apid: Apid::new(1, 2, 3, 4).expect("in range"),
            aseq: 9,
            time: 77,
            flags: Flags::NONE,
        };
        let good = InDoubt { head: head.clone(), key: [7; 16], reason: DoubtReason::Deadline };
        let bytes = Payload::from(good).encode().expect("in range");
        assert!(decode(RecordType::InDoubt, &bytes).is_ok());
        // An unknown reason code.
        let mut bad = bytes.clone();
        *bad.last_mut().expect("not empty") = 99;
        assert_eq!(decode(RecordType::InDoubt, &bad), Err(DecodeError::Invalid("in-doubt reason")));
        // A flag bit this version does not define.
        let mut bad = bytes.clone();
        bad[28] = 0x80;
        assert_eq!(decode(RecordType::InDoubt, &bad), Err(DecodeError::Invalid("record flags")));
        // An apid whose slot is out of range.
        let mut bad = bytes;
        bad[2] = 0xFF;
        assert_eq!(decode(RecordType::InDoubt, &bad), Err(DecodeError::Invalid("apid")));
        // A taint whose spill is not ascending.
        let mut out = Writer::new();
        Taint { secrecy: 0, untrusted: false, spill: vec![300, 200] }
            .encode(&mut out)
            .expect("short");
        assert_eq!(
            Taint::decode(&mut Reader::new(out.as_slice())),
            Err(DecodeError::Invalid("taint spill"))
        );
    }

    /// The layout of one record, byte by byte, so a change to an encoding is a red test and
    /// not a silent new format.
    #[test]
    fn the_layout_of_a_spawn_record_is_pinned() {
        let record = Spawn {
            head: Head {
                apid: Apid::new(0x0102, 0x0304, 0x05_0607, 0x08_090A_0B0C).expect("in range"),
                aseq: 0x11,
                time: 0x2233,
                flags: Flags::GROUP_NEXT,
            },
            child: Apid::new(0, 1, 2, 3).expect("in range"),
            index: 0x0201,
            budget_tokens: 1_000,
            budget_micros: 0x0102_0304_0506_0708,
        };
        let bytes = Payload::from(record).encode().expect("in range");
        #[rustfmt::skip]
        let expected: &[u8] = &[
            // head: apid (big-endian), aseq, time, flags
            0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B, 0x0C,
            0x11, 0, 0, 0, 0, 0, 0, 0,
            0x33, 0x22, 0, 0, 0, 0, 0, 0,
            0x01,
            // child
            0, 0, 0, 1, 0, 0, 2, 0, 0, 0, 0, 3,
            // index, budget_tokens, budget_micros
            0x01, 0x02,
            0xE8, 0x03, 0, 0, 0, 0, 0, 0,
            0x08, 0x07, 0x06, 0x05, 0x04, 0x03, 0x02, 0x01,
        ];
        assert_eq!(bytes, expected);
    }

    #[test]
    fn a_payload_survives_sealing_and_a_batch() {
        let key = [0x5A; KEY_BYTES];
        let mut r = Gen::new(42);
        let payloads: Vec<Payload> =
            RecordType::ALL.iter().map(|&record| sample(record, &mut r)).collect();
        let mut writer = BatchWriter::new(1_000, [9; 32], 7);
        for payload in &payloads {
            let record = payload.record_type();
            let plain = payload.encode().expect("in range");
            let stored = if record.is_sealed() {
                let context = SealContext {
                    key_id: 7,
                    shard: 3,
                    owner_epoch: 5,
                    boot: 2,
                    tenant: 11,
                    sseq: writer.next_sseq().expect("room"),
                    part: 0,
                    type_field: record.tag(),
                    ver: PAYLOAD_V1,
                };
                seal(&key, &context, &plain)
            } else {
                plain
            };
            let tenant = if record.is_sealed() { 11 } else { 0 };
            writer.push(record, PAYLOAD_V1, tenant, &stored).expect("fits");
        }
        let bytes = writer.finish();
        let batch = BatchView::parse(&bytes).expect("a valid batch");
        let mut seen = Vec::new();
        for view in batch.records() {
            let record = view.header.record_type().expect("known");
            let plain = if record.is_sealed() {
                let context = SealContext {
                    key_id: batch.header().key_id,
                    shard: 3,
                    owner_epoch: 5,
                    boot: 2,
                    tenant: view.header.tenant,
                    sseq: view.header.sseq,
                    part: 0,
                    type_field: view.header.type_field,
                    ver: view.header.ver,
                };
                open(&key, &context, view.payload).expect("the seal holds")
            } else {
                view.payload.to_vec()
            };
            seen.push(Payload::decode(record, view.header.ver, &plain).expect("decodes"));
        }
        assert_eq!(seen, payloads);
    }

    #[test]
    fn typical_records_stay_near_the_sizes_the_design_assumes() {
        let head = Head {
            apid: Apid::new(1, 2, 3, 4).expect("in range"),
            aseq: 9,
            time: 77,
            flags: Flags::NONE,
        };
        let mut out = Writer::new();
        head.encode(&mut out).expect("fixed");
        assert_eq!(out.len(), 29);
        let verdict = Verdict {
            head: head.clone(),
            turn_aseq: 8,
            call: 0,
            action: Syscall::ToolCall,
            outcome: Outcome::Allow,
            reason: HeldReason::None,
            bundle: 41,
            entities: 3,
            policies: vec![17],
            caps: vec![5],
            args_hash: [1; 16],
            taint_hash: [2; 16],
            budget_tokens: 1,
            budget_micros: 2,
        };
        // ADR-0009 estimates about 120 bytes.
        assert_eq!(Payload::from(verdict).encode().expect("in range").len(), 114);
        let intent = Intent {
            head,
            turn_sseq: 8,
            call: 0,
            key: [3; 16],
            action: Syscall::ToolCall,
            class: EffectClass::Idempotent,
            tool: Text::new("stripe.refund").expect("short"),
            args_hash: [1; 16],
            send_deadline: 1,
            settle_window: 2,
            key_window: 3,
            cache: None,
            args: Body::Inline(vec![b'x'; 60]),
        };
        // ADR-0008 estimates about 170 bytes with the arguments.
        assert_eq!(Payload::from(intent).encode().expect("in range").len(), 175);
    }
}
