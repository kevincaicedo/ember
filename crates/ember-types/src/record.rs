//! The record header and the record types of log format v1 (ADR-0004 D2, D10).
//!
//! ```text
//! Record = { type: u16 (bit 15 = skippable), ver: u8, len: u32,
//!            tenant: u32, sseq: u64,          // 19 plaintext bytes
//!            payload: [u8; len] }             // sealed when the record carries tenant data
//! ```

use crate::codec::{DecodeError, Reader, Writer};

/// The size of the plaintext record header.
pub const RECORD_HEADER_BYTES: usize = 19;
/// Bit 15 of the type field: a reader that does not know the type may skip the record.
/// Only advisory records may set it (ADR-0004 D10).
pub const SKIPPABLE: u16 = 1 << 15;
/// The tenant of a record that belongs to a shard and to no tenant.
pub const NO_TENANT: u32 = 0;

macro_rules! record_types {
    ($( $(#[$doc:meta])* $name:ident = $tag:literal, sealed = $sealed:literal; )+) => {
        /// A record type of log format v1. The tags are frozen: a tag is never reused, and a
        /// new type is a version event (ADR-0004 D10).
        #[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
        #[repr(u16)]
        pub enum RecordType {
            $( $(#[$doc])* $name = $tag, )+
        }

        impl RecordType {
            /// Every v1 type, in tag order.
            pub const ALL: &'static [RecordType] = &[ $( RecordType::$name, )+ ];

            /// The type with this tag, ignoring the skippable bit.
            #[must_use]
            pub const fn from_tag(tag: u16) -> Option<RecordType> {
                match tag & !SKIPPABLE {
                    $( $tag => Some(RecordType::$name), )+
                    _ => None,
                }
            }

            /// The type's name, as the ADRs write it.
            #[must_use]
            pub const fn name(self) -> &'static str {
                match self {
                    $( RecordType::$name => stringify!($name), )+
                }
            }

            /// Whether the payload is sealed. Records that belong to a tenant are; the
            /// three records that describe a shard's ownership are not, because a member
            /// must read them before it holds any tenant key.
            #[must_use]
            pub const fn is_sealed(self) -> bool {
                match self {
                    $( RecordType::$name => $sealed, )+
                }
            }
        }
    };
}

record_types! {
    /// An aproc is created.
    Create = 1, sealed = true;
    /// A message is accepted into an aproc's mailbox.
    Msg = 2, sealed = true;
    /// A model call is about to start.
    Attempt = 3, sealed = true;
    /// A model call ended without a turn.
    AttemptFailed = 4, sealed = true;
    /// A model call's output is committed.
    Turn = 5, sealed = true;
    /// A policy decision on one syscall.
    Verdict = 6, sealed = true;
    /// An effect is about to be sent.
    Intent = 7, sealed = true;
    /// One send of an effect.
    EffectAttempt = 8, sealed = true;
    /// An effect's outcome is unknown.
    InDoubt = 9, sealed = true;
    /// An in-doubt effect was resolved.
    Resolution = 10, sealed = true;
    /// Evidence about an effect's outcome.
    Evidence = 11, sealed = true;
    /// An effect's result.
    Result = 12, sealed = true;
    /// A capability is granted.
    CapGrant = 13, sealed = true;
    /// A capability is revoked.
    CapRevoke = 14, sealed = true;
    /// History up to a point is replaced by a summary.
    Compact = 15, sealed = true;
    /// A child aproc is spawned.
    Spawn = 16, sealed = true;
    /// An aproc is forked from another.
    Fork = 17, sealed = true;
    /// A snapshot of an aproc's hands.
    Snapshot = 18, sealed = true;
    /// An aproc changes state.
    State = 19, sealed = true;
    /// An aproc moved to another group.
    Moved = 20, sealed = true;
    /// A body too large to sit inline.
    Blob = 21, sealed = true;
    /// A request stored as references to shared prefix segments.
    PrefixRef = 22, sealed = true;
    /// A member promises to refuse older owner epochs.
    Fence = 23, sealed = false;
    /// A new owner epoch starts.
    EpochStart = 24, sealed = false;
    /// A superseded suffix of a shard is dropped.
    Truncate = 25, sealed = false;
    /// A message is set aside instead of consumed.
    DeadLetter = 26, sealed = true;
}

impl RecordType {
    /// The type's tag on the wire.
    #[must_use]
    pub const fn tag(self) -> u16 {
        self as u16
    }
}

/// The 19 plaintext bytes in front of every record.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct RecordHeader {
    /// The type field as written: the tag, and bit 15 when the record is skippable.
    pub type_field: u16,
    /// The version of the payload's encoding.
    pub ver: u8,
    /// The payload's length in bytes, the seal's tag included.
    pub len: u32,
    /// The tenant the record belongs to, or [`NO_TENANT`].
    pub tenant: u32,
    /// The record's position in its shard.
    pub sseq: u64,
}

impl RecordHeader {
    /// The record's type, when this reader knows it.
    #[must_use]
    pub const fn record_type(&self) -> Option<RecordType> {
        RecordType::from_tag(self.type_field)
    }

    /// Whether a reader that does not know the type may skip the record.
    #[must_use]
    pub const fn is_skippable(&self) -> bool {
        self.type_field & SKIPPABLE != 0
    }

    /// Writes the 19 bytes.
    pub fn encode(&self, out: &mut Writer) {
        out.u16(self.type_field);
        out.u8(self.ver);
        out.u32(self.len);
        out.u32(self.tenant);
        out.u64(self.sseq);
    }

    /// Reads the 19 bytes. The type is not checked here: the batch reader decides what an
    /// unknown type means.
    ///
    /// # Errors
    /// [`DecodeError::Truncated`].
    pub fn decode(input: &mut Reader<'_>) -> Result<RecordHeader, DecodeError> {
        Ok(RecordHeader {
            type_field: input.u16()?,
            ver: input.u8()?,
            len: input.u32()?,
            tenant: input.u32()?,
            sseq: input.u64()?,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn there_are_26_types_with_distinct_frozen_tags() {
        assert_eq!(RecordType::ALL.len(), 26);
        for (index, record) in RecordType::ALL.iter().enumerate() {
            assert_eq!(usize::from(record.tag()), index + 1, "{}", record.name());
            assert_eq!(RecordType::from_tag(record.tag()), Some(*record));
            assert_eq!(RecordType::from_tag(record.tag() | SKIPPABLE), Some(*record));
        }
        assert_eq!(RecordType::from_tag(0), None);
        assert_eq!(RecordType::from_tag(27), None);
        // A few tags spelled out, so a reordering of the list cannot pass unnoticed.
        assert_eq!(RecordType::Create.tag(), 1);
        assert_eq!(RecordType::Turn.tag(), 5);
        assert_eq!(RecordType::Intent.tag(), 7);
        assert_eq!(RecordType::Blob.tag(), 21);
        assert_eq!(RecordType::DeadLetter.tag(), 26);
    }

    #[test]
    fn only_the_shard_ownership_records_are_plaintext() {
        let plain: Vec<&str> =
            RecordType::ALL.iter().filter(|r| !r.is_sealed()).map(|r| r.name()).collect();
        assert_eq!(plain, ["Fence", "EpochStart", "Truncate"]);
    }

    #[test]
    fn the_header_is_19_bytes_and_round_trips() {
        let header = RecordHeader {
            type_field: RecordType::Turn.tag() | SKIPPABLE,
            ver: 1,
            len: 0x0102_0304,
            tenant: 9,
            sseq: 0x1122_3344_5566_7788,
        };
        let mut out = Writer::new();
        header.encode(&mut out);
        assert_eq!(out.len(), RECORD_HEADER_BYTES);
        let bytes = out.into_vec();
        assert_eq!(bytes[..3], [0x05, 0x80, 0x01]);
        let mut input = Reader::new(&bytes);
        assert_eq!(RecordHeader::decode(&mut input), Ok(header));
        assert!(header.is_skippable());
        assert_eq!(header.record_type(), Some(RecordType::Turn));
    }
}
