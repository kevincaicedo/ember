//! Ember's shared types, and log format v1.
//!
//! - Identifiers: [`Apid`], [`Lsn`].
//! - The log format of ADR-0004: the batch one shard stages per loop iteration
//!   ([`BatchWriter`], [`BatchView`]), its records ([`RecordType`], [`RecordHeader`]), the
//!   shard's hash chain ([`BatchView::chain_hash`], [`genesis_hash`]) and sealing
//!   ([`seal`], [`open`]), and the payload of every record type ([`Payload`]).
//!
//! The format is the same bytes on every platform: little-endian, fixed-width, no
//! machine-sized integer.

mod apid;
mod batch;
mod body;
pub mod codec;
pub mod keys;
mod lsn;
mod payload;
mod record;
mod seal;
mod wire;

pub use apid::{
    APID_BYTES, APID_TEXT_LEN, Apid, ApidError, COUNTER_MAX, OWNER_EPOCH_MAX, SLOTS_PER_GROUP,
};
pub use batch::{
    BATCH_BYTES_MAX, BATCH_FORMAT_V1, BatchView, BatchWriter, FLEET_ID_BYTES, HASH_BYTES, Hash32,
    RecordView, Records, SHARD_HEADER_BYTES, ShardHeader, genesis_hash, shard_id, skippable,
};
pub use body::{BLOB_PART_BYTES, Body, INLINE_BODY_MAX, REF_BYTES, Ref};
pub use codec::{DecodeError, EncodeError};
pub use lsn::Lsn;
pub use payload::{
    Attempt, AttemptFailed, Blob, CapGrant, CapRevoke, Compact, Create, DeadLetter, EffectAttempt,
    EpochStart, Evidence, Fence, Flags, Fork, Head, InDoubt, Intent, Moved, Msg, NO_CALL,
    PAYLOAD_V1, Payload, PrefixRef, Resolution, Result as ResultRecord, Snapshot, Spawn, State,
    TimerOp, Truncate, Turn, Usage, Verdict,
};
pub use record::{NO_TENANT, RECORD_HEADER_BYTES, RecordHeader, RecordType, SKIPPABLE};
pub use seal::{KEY_BYTES, SEAL_TAG_BYTES, SealContext, open, seal, tenant_key};
pub use wire::{
    AprocState, DeadReason, Decision, DoubtReason, Durability, EffectClass, EvidenceKind,
    FailReason, Hash16, HeldReason, MsgSource, Outcome, ResultStatus, SchedClass, SendKind, Signal,
    SnapshotKind, StopReason, Syscall, Taint, Text, Wire,
};
