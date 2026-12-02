//! References to bodies (ADR-0004 D2, D4).
//!
//! A record keeps a small body inline and points at a large one. The pointer survives
//! shard moves and failover because it names a position in the shard's sequence, not a
//! place on a disk.

use crate::codec::{DecodeError, Reader, Writer};

/// Bodies up to this size sit inline in their record (ADR-0004 D4).
pub const INLINE_BODY_MAX: usize = 4 << 10;
/// The size of one part of a body stored in a blob extent (ADR-0004 D4).
pub const BLOB_PART_BYTES: usize = 1 << 20;
/// The size of an encoded [`Ref`].
pub const REF_BYTES: usize = 8 + 4 + 4 + 4;

/// A pointer to a body.
///
/// `offset` counts from the start of the referenced record's decrypted payload. `part`
/// selects one part of a body stored in several parts, and is 0 for a body in one piece.
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Ref {
    /// The position in the shard of the record that holds the body.
    pub sseq: u64,
    /// The part of a multi-part body.
    pub part: u32,
    /// Where the body starts in the record's decrypted payload.
    pub offset: u32,
    /// The body's length in bytes.
    pub len: u32,
}

impl Ref {
    /// Writes the 20 bytes.
    pub fn encode(&self, out: &mut Writer) {
        out.u64(self.sseq);
        out.u32(self.part);
        out.u32(self.offset);
        out.u32(self.len);
    }

    /// Reads the 20 bytes.
    ///
    /// # Errors
    /// [`DecodeError::Truncated`].
    pub fn decode(input: &mut Reader<'_>) -> Result<Ref, DecodeError> {
        Ok(Ref { sseq: input.u64()?, part: input.u32()?, offset: input.u32()?, len: input.u32()? })
    }
}

/// A body as a record carries it: the bytes themselves when they are small, a pointer when
/// they are not.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Body {
    /// The body's bytes, at most [`INLINE_BODY_MAX`].
    Inline(Vec<u8>),
    /// A pointer to the body.
    Stored(Ref),
}

impl Body {
    /// An empty inline body.
    #[must_use]
    pub fn empty() -> Body {
        Body::Inline(Vec::new())
    }

    /// Writes a tag byte, then the inline bytes with a `u16` length or the pointer.
    ///
    /// # Errors
    /// An inline body larger than [`INLINE_BODY_MAX`].
    pub fn encode(&self, out: &mut Writer) -> Result<(), crate::codec::EncodeError> {
        match self {
            Body::Inline(bytes) => {
                if bytes.len() > INLINE_BODY_MAX {
                    return Err(crate::codec::EncodeError::TooLong("inline body"));
                }
                out.u8(0);
                out.short_bytes("inline body", bytes)
            }
            Body::Stored(pointer) => {
                out.u8(1);
                pointer.encode(out);
                Ok(())
            }
        }
    }

    /// Reads what [`Body::encode`] wrote.
    ///
    /// # Errors
    /// A truncated input, an unknown tag, or an inline body past the limit.
    pub fn decode(input: &mut Reader<'_>) -> Result<Body, DecodeError> {
        match input.u8()? {
            0 => {
                let bytes = input.short_bytes()?;
                if bytes.len() > INLINE_BODY_MAX {
                    return Err(DecodeError::Invalid("inline body"));
                }
                Ok(Body::Inline(bytes.to_vec()))
            }
            1 => Ok(Body::Stored(Ref::decode(input)?)),
            _ => Err(DecodeError::Invalid("body tag")),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_ref_is_20_bytes_and_round_trips() {
        let pointer = Ref { sseq: 9, part: 2, offset: 100, len: 4096 };
        let mut out = Writer::new();
        pointer.encode(&mut out);
        assert_eq!(out.len(), REF_BYTES);
        let bytes = out.into_vec();
        assert_eq!(Ref::decode(&mut Reader::new(&bytes)), Ok(pointer));
    }

    #[test]
    fn bodies_round_trip_and_the_inline_limit_holds() {
        for body in [
            Body::empty(),
            Body::Inline(b"small".to_vec()),
            Body::Inline(vec![7; INLINE_BODY_MAX]),
            Body::Stored(Ref { sseq: 1, part: 0, offset: 0, len: 5 << 20 }),
        ] {
            let mut out = Writer::new();
            body.encode(&mut out).expect("within the limit");
            let bytes = out.into_vec();
            let mut input = Reader::new(&bytes);
            assert_eq!(Body::decode(&mut input), Ok(body));
            assert_eq!(input.finish(), Ok(()));
        }
        let mut out = Writer::new();
        assert!(Body::Inline(vec![0; INLINE_BODY_MAX + 1]).encode(&mut out).is_err());
        assert_eq!(Body::decode(&mut Reader::new(&[2])), Err(DecodeError::Invalid("body tag")));
    }
}
