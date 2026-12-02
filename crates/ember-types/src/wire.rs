//! The field encodings the record payloads are built from (`docs/interfaces-m0.md` §7).
//!
//! Every encoding is canonical: a value has one byte form, and a decoder refuses any other.
//! So `encode(decode(bytes)) == bytes` for every input that decodes.

use crate::apid::Apid;
use crate::body::{Body, Ref};
use crate::codec::{DecodeError, EncodeError, Reader, Writer};

/// 16 bytes of a hash: a key, a message id, or a digest of arguments.
pub type Hash16 = [u8; 16];

/// A value with a fixed byte form inside a record payload.
pub trait Wire: Sized {
    /// Appends the value.
    ///
    /// # Errors
    /// A field longer than its length prefix can express.
    fn encode(&self, out: &mut Writer) -> Result<(), EncodeError>;

    /// Reads the value.
    ///
    /// # Errors
    /// A truncated input, or bytes that are not the canonical form of a value.
    fn decode(input: &mut Reader<'_>) -> Result<Self, DecodeError>;
}

macro_rules! wire_int {
    ($($ty:ident),*) => {$(
        impl Wire for $ty {
            fn encode(&self, out: &mut Writer) -> Result<(), EncodeError> {
                out.$ty(*self);
                Ok(())
            }

            fn decode(input: &mut Reader<'_>) -> Result<Self, DecodeError> {
                input.$ty()
            }
        }
    )*};
}
wire_int!(u8, u16, u32, u64);

impl Wire for bool {
    fn encode(&self, out: &mut Writer) -> Result<(), EncodeError> {
        out.bool(*self);
        Ok(())
    }

    fn decode(input: &mut Reader<'_>) -> Result<Self, DecodeError> {
        input.bool("flag")
    }
}

impl<const N: usize> Wire for [u8; N] {
    fn encode(&self, out: &mut Writer) -> Result<(), EncodeError> {
        out.raw(self);
        Ok(())
    }

    fn decode(input: &mut Reader<'_>) -> Result<Self, DecodeError> {
        input.array::<N>()
    }
}

impl Wire for Apid {
    fn encode(&self, out: &mut Writer) -> Result<(), EncodeError> {
        out.raw(&self.to_bytes());
        Ok(())
    }

    fn decode(input: &mut Reader<'_>) -> Result<Self, DecodeError> {
        Apid::from_bytes(input.array()?).map_err(|_| DecodeError::Invalid("apid"))
    }
}

impl Wire for Ref {
    fn encode(&self, out: &mut Writer) -> Result<(), EncodeError> {
        Ref::encode(self, out);
        Ok(())
    }

    fn decode(input: &mut Reader<'_>) -> Result<Self, DecodeError> {
        Ref::decode(input)
    }
}

impl Wire for Body {
    fn encode(&self, out: &mut Writer) -> Result<(), EncodeError> {
        Body::encode(self, out)
    }

    fn decode(input: &mut Reader<'_>) -> Result<Self, DecodeError> {
        Body::decode(input)
    }
}

/// An optional value: a tag byte 0, or a tag byte 1 and the value.
impl<T: Wire> Wire for Option<T> {
    fn encode(&self, out: &mut Writer) -> Result<(), EncodeError> {
        match self {
            None => out.u8(0),
            Some(value) => {
                out.u8(1);
                value.encode(out)?;
            }
        }
        Ok(())
    }

    fn decode(input: &mut Reader<'_>) -> Result<Self, DecodeError> {
        match input.u8()? {
            0 => Ok(None),
            1 => Ok(Some(T::decode(input)?)),
            _ => Err(DecodeError::Invalid("option tag")),
        }
    }
}

/// A list: a `u16` count, then the items. A list of bytes is an opaque byte string of at
/// most 65,535 bytes.
impl<T: Wire> Wire for Vec<T> {
    fn encode(&self, out: &mut Writer) -> Result<(), EncodeError> {
        let count = u16::try_from(self.len()).map_err(|_| EncodeError::TooLong("list"))?;
        out.u16(count);
        self.iter().try_for_each(|item| item.encode(out))
    }

    fn decode(input: &mut Reader<'_>) -> Result<Self, DecodeError> {
        let count = usize::from(input.u16()?);
        // Every item takes at least one byte, so a count beyond the input is a lie. This
        // also keeps a hostile count from reserving memory.
        if count > input.remaining() {
            return Err(DecodeError::Truncated);
        }
        let mut items = Vec::with_capacity(count);
        for _ in 0..count {
            items.push(T::decode(input)?);
        }
        Ok(items)
    }
}

/// A short text: a `u8` length, then UTF-8. Names of models, tools and agents.
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Text(String);

impl Text {
    /// The longest text, in bytes.
    pub const MAX: usize = 255;

    /// A text, when `value` is at most [`Text::MAX`] bytes.
    ///
    /// # Errors
    /// A longer value.
    pub fn new(value: impl Into<String>) -> Result<Text, EncodeError> {
        let value = value.into();
        if value.len() > Text::MAX {
            return Err(EncodeError::TooLong("text"));
        }
        Ok(Text(value))
    }

    /// The text.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl Wire for Text {
    fn encode(&self, out: &mut Writer) -> Result<(), EncodeError> {
        let len = u8::try_from(self.0.len()).map_err(|_| EncodeError::TooLong("text"))?;
        out.u8(len);
        out.raw(self.0.as_bytes());
        Ok(())
    }

    fn decode(input: &mut Reader<'_>) -> Result<Self, DecodeError> {
        let len = usize::from(input.u8()?);
        let text =
            core::str::from_utf8(input.raw(len)?).map_err(|_| DecodeError::Invalid("text"))?;
        Ok(Text(text.to_owned()))
    }
}

/// The labels a value or an aproc carries (ADR-0009 D7).
///
/// Secrecy labels are interned per tenant: label `n` below 128 is bit `n` of `secrecy`, and
/// a label from 128 up is a number in `spill`. Integrity has two values.
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct Taint {
    /// The secrecy labels numbered below 128, one bit each.
    pub secrecy: u128,
    /// Whether the value came from an untrusted source.
    pub untrusted: bool,
    /// The secrecy labels numbered 128 and above, in ascending order with no repeat.
    pub spill: Vec<u32>,
}

impl Taint {
    /// No secrecy label, trusted.
    #[must_use]
    pub fn public() -> Taint {
        Taint::default()
    }

    /// The union of two taints: every secrecy label of either, untrusted if either is.
    #[must_use]
    pub fn join(&self, other: &Taint) -> Taint {
        let mut spill: Vec<u32> = self.spill.iter().chain(&other.spill).copied().collect();
        spill.sort_unstable();
        spill.dedup();
        Taint {
            secrecy: self.secrecy | other.secrecy,
            untrusted: self.untrusted || other.untrusted,
            spill,
        }
    }
}

impl Wire for Taint {
    fn encode(&self, out: &mut Writer) -> Result<(), EncodeError> {
        out.raw(&self.secrecy.to_le_bytes());
        out.bool(self.untrusted);
        self.spill.encode(out)
    }

    fn decode(input: &mut Reader<'_>) -> Result<Self, DecodeError> {
        let secrecy = u128::from_le_bytes(input.array()?);
        let untrusted = input.bool("untrusted")?;
        let spill = Vec::<u32>::decode(input)?;
        let canonical = spill.windows(2).all(|pair| pair[0] < pair[1])
            && spill.first().is_none_or(|&label| label >= 128);
        if !canonical {
            return Err(DecodeError::Invalid("taint spill"));
        }
        Ok(Taint { secrecy, untrusted, spill })
    }
}

/// Declares an enum whose values are frozen one-byte codes.
macro_rules! codes {
    ($(#[$meta:meta])* $name:ident, $what:literal {
        $($(#[$vmeta:meta])* $variant:ident = $code:literal),* $(,)?
    }) => {
        $(#[$meta])*
        #[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
        #[repr(u8)]
        pub enum $name {
            $($(#[$vmeta])* $variant = $code),*
        }

        impl $name {
            /// Every value, in code order.
            pub const ALL: &'static [$name] = &[$($name::$variant),*];

            /// The value's code in the log.
            #[must_use]
            pub const fn code(self) -> u8 {
                self as u8
            }

            /// The value with this code.
            #[must_use]
            pub const fn from_code(code: u8) -> Option<$name> {
                match code {
                    $($code => Some($name::$variant),)*
                    _ => None,
                }
            }
        }

        impl $crate::wire::Wire for $name {
            fn encode(
                &self,
                out: &mut $crate::codec::Writer,
            ) -> Result<(), $crate::codec::EncodeError> {
                out.u8(self.code());
                Ok(())
            }

            fn decode(
                input: &mut $crate::codec::Reader<'_>,
            ) -> Result<Self, $crate::codec::DecodeError> {
                $name::from_code(input.u8()?).ok_or($crate::codec::DecodeError::Invalid($what))
            }
        }
    };
}

codes! {
    /// The scheduling class of an aproc (ADR-0006).
    SchedClass, "scheduling class" {
        /// Real-time work, such as a voice turn.
        Rt = 0,
        /// A person or a caller is waiting.
        Int = 1,
        /// Nobody is waiting.
        Bg = 2,
    }
}

codes! {
    /// How durable a commit must be before it is acknowledged (ADR-0012 D2).
    Durability, "durability class" {
        /// The owner's fsync.
        Local = 1,
        /// The owner's fsync and one follower's on another node.
        Zone = 2,
        /// The owner's fsync and one follower's in another availability zone.
        Region = 3,
    }
}

codes! {
    /// A lifecycle state of an aproc (ADR-0003 D9). `Moving` is ADR-0005 D5.
    AprocState, "aproc state" {
        /// Created, and no message yet.
        Created = 1,
        /// Waiting for the scheduler.
        Runnable = 2,
        /// Running a slice. Lives only in memory, and is never logged.
        InSlice = 3,
        /// Waiting for an effect, a timer, a person or a child.
        Awaiting = 4,
        /// Evicted to its record. Never logged: parking writes nothing.
        Parked = 5,
        /// Stopped until a person or a budget releases it.
        Held = 6,
        /// Finished. Messages to it are dead-lettered.
        Exited = 7,
        /// Being copied to another group. Writes are refused until `Moved`.
        Moving = 8,
    }
}

codes! {
    /// Why an aproc or a call is held.
    HeldReason, "held reason" {
        /// Not held.
        None = 0,
        /// An effect's outcome is unknown (ADR-0008 D6).
        InDoubt = 1,
        /// A person must approve a call.
        Approval = 2,
        /// The taint rule stopped a call.
        Taint = 3,
        /// The budget is spent.
        Budget = 4,
        /// A tool is degraded.
        ToolDegraded = 5,
        /// The cell's view of revocations is too old.
        RevocationStale = 6,
        /// The policy library failed three times on this aproc.
        PolicyCrash = 7,
        /// Three model attempts in a row failed.
        AttemptsExhausted = 8,
        /// A `hold` signal.
        Signal = 9,
    }
}

codes! {
    /// An out-of-band signal (ADR-0003 D3).
    Signal, "signal" {
        /// The state change did not come from a signal.
        None = 0,
        /// Stop the aproc for good.
        Cancel = 1,
        /// Hold the aproc.
        Hold = 2,
        /// Release a held aproc.
        Release = 3,
    }
}

codes! {
    /// Where a message came from.
    MsgSource, "message source" {
        /// A client, through the API.
        Client = 1,
        /// A timer that fired. The message id is the timer's id.
        Timer = 2,
        /// Another aproc.
        Aproc = 3,
        /// The wake-up that commits with an effect's `Result`.
        Effect = 4,
        /// A webhook.
        Webhook = 5,
        /// A person's reply to `human.ask`.
        Human = 6,
        /// A child's exit.
        Child = 7,
    }
}

codes! {
    /// Why a model call produced no turn.
    FailReason, "attempt failure" {
        /// The provider answered 429.
        RateLimited = 1,
        /// The provider answered 5xx.
        ProviderError = 2,
        /// The stream stopped sending.
        Stalled = 3,
        /// The stream ended early.
        Truncated = 4,
        /// A signal aborted the slice.
        Signal = 5,
        /// Another attempt of the same slice won.
        HedgeLost = 6,
        /// The client went away (gate mode). ADR-0007 calls this `Aborted`.
        Disconnected = 7,
        /// The cell crashed while the call was open. Written at recovery.
        Crashed = 8,
        /// The provider refused the request (4xx other than 429).
        Rejected = 9,
        /// The answer arrived after the call's slot was closed.
        Late = 10,
    }
}

codes! {
    /// Why a model stopped.
    StopReason, "stop reason" {
        /// The model finished its turn.
        EndTurn = 1,
        /// The model asked for tool calls.
        ToolUse = 2,
        /// The output reached `max_tokens`.
        MaxTokens = 3,
        /// A stop sequence matched.
        StopSequence = 4,
        /// The model refused.
        Refusal = 5,
        /// The provider paused a long turn.
        Pause = 6,
        /// A reason this version does not name.
        Other = 255,
    }
}

codes! {
    /// A policy decision (ADR-0009 D1). A higher code wins.
    Outcome, "verdict outcome" {
        /// The call may run.
        Allow = 1,
        /// The call waits for capacity.
        Queued = 2,
        /// The call waits for a person or a budget.
        Held = 3,
        /// The call may not run.
        Deny = 4,
    }
}

codes! {
    /// The class of an effect (ADR-0008 D2).
    EffectClass, "effect class" {
        /// Safe to run again.
        Pure = 1,
        /// Safe to retry with the same key.
        Idempotent = 2,
        /// Can be queried and undone.
        Compensable = 3,
        /// Never retried automatically.
        Irreversible = 4,
        /// Undeclared. Treated as irreversible.
        Unknown = 5,
    }
}

codes! {
    /// What a send after the first is for.
    SendKind, "send kind" {
        /// The same request again, with the same key.
        Resend = 1,
        /// A status query for a compensable effect.
        Status = 2,
        /// The undo of a compensable effect.
        Undo = 3,
    }
}

codes! {
    /// Why an effect's outcome is unknown.
    DoubtReason, "in-doubt reason" {
        /// The send deadline passed with no result.
        Deadline = 1,
        /// The downstream no longer remembers the key.
        KeyWindow = 2,
        /// The transport broke after the request left.
        Transport = 3,
    }
}

codes! {
    /// A person's decision about a call.
    Decision, "decision" {
        /// The effect happened.
        Done = 1,
        /// The effect did not happen. One more send is allowed.
        NotDone = 2,
        /// Undo the effect.
        Compensate = 3,
        /// A held call may run.
        Approved = 4,
        /// A held call may not run.
        Denied = 5,
    }
}

codes! {
    /// What a piece of evidence is.
    EvidenceKind, "evidence kind" {
        /// An outcome that arrived after the `Result`.
        LateOutcome = 1,
        /// The reply to a status query.
        StatusReply = 2,
        /// A note from a person.
        HumanNote = 3,
    }
}

codes! {
    /// How an effect ended.
    ResultStatus, "result status" {
        /// The tool answered.
        Ok = 1,
        /// The tool answered with an error.
        ToolError = 2,
        /// The deadline passed. The kernel wrote this result.
        Deadline = 3,
        /// A stub answered, in a fork or a replay.
        Stub = 4,
        /// The call was cancelled.
        Cancelled = 5,
    }
}

codes! {
    /// What a snapshot holds.
    SnapshotKind, "snapshot kind" {
        /// The memory and disk of a hands microVM.
        Hands = 1,
    }
}

codes! {
    /// Why a message was never consumed.
    DeadReason, "dead-letter reason" {
        /// The aproc had exited.
        Exited = 1,
    }
}

codes! {
    /// A syscall of the agent ABI (DESIGN §7.4).
    Syscall, "syscall" {
        /// `model.complete`
        ModelComplete = 1,
        /// `model.embed`
        ModelEmbed = 2,
        /// `model.transcribe`
        ModelTranscribe = 3,
        /// `model.speak`
        ModelSpeak = 4,
        /// `ctx.assemble`
        CtxAssemble = 10,
        /// `ctx.compact`
        CtxCompact = 11,
        /// `ctx.read`
        CtxRead = 12,
        /// `log.read`
        LogRead = 13,
        /// `spawn`
        Spawn = 20,
        /// `fork`
        Fork = 21,
        /// `exit`
        Exit = 22,
        /// `signal`
        Signal = 23,
        /// `wait`
        Wait = 24,
        /// `sleep`
        Sleep = 30,
        /// `sleep_until`
        SleepUntil = 31,
        /// `subscribe`
        Subscribe = 32,
        /// `yield`
        Yield = 33,
        /// `tool.call`
        ToolCall = 40,
        /// `tool.subscribe`
        ToolSubscribe = 41,
        /// `net.fetch`
        NetFetch = 42,
        /// `human.ask`
        HumanAsk = 43,
        /// `mem.get`
        MemGet = 50,
        /// `mem.put`
        MemPut = 51,
        /// `mem.scan`
        MemScan = 52,
        /// `mem.search`
        MemSearch = 53,
        /// `mem.share`
        MemShare = 54,
        /// `hands.acquire`
        HandsAcquire = 60,
        /// `hands.exec`
        HandsExec = 61,
        /// `hands.fs`
        HandsFs = 62,
        /// `hands.release`
        HandsRelease = 63,
        /// `cap.list`
        CapList = 70,
        /// `cap.attenuate`
        CapAttenuate = 71,
        /// `cap.delegate`
        CapDelegate = 72,
        /// `cap.revoke`
        CapRevoke = 73,
    }
}
