//! The byte-level reader and writer every Ember encoding uses.
//!
//! All integers are little-endian and have a fixed width. Nothing depends on the machine's
//! word size, so the bytes are the same on x86-64 and arm64 (ADR-0004, Platforms).

use core::fmt;

/// Why bytes are not a valid encoding.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum DecodeError {
    /// The input ends before the value does.
    Truncated,
    /// Bytes are left over after the value.
    TrailingBytes,
    /// The batch format version is one this reader does not know.
    UnsupportedFormat(u16),
    /// The record type is unknown and not marked skippable.
    UnknownType(u16),
    /// The record's payload version is one this reader does not know.
    UnsupportedVersion {
        /// The record type's tag.
        record: u16,
        /// The version found.
        version: u8,
    },
    /// The batch is larger than [`BATCH_BYTES_MAX`](crate::BATCH_BYTES_MAX).
    BatchTooLarge,
    /// The batch holds a different number of records than its header says.
    CountMismatch,
    /// A record's `sseq` does not follow the one before it.
    SseqGap,
    /// A field holds a value its type does not allow. The text names the field.
    Invalid(&'static str),
    /// The sealed payload does not open: wrong key, wrong position, or changed bytes.
    SealBroken,
}

impl fmt::Display for DecodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            DecodeError::Truncated => f.write_str("the input ends before the value does"),
            DecodeError::TrailingBytes => f.write_str("bytes are left over after the value"),
            DecodeError::UnsupportedFormat(fmt) => write!(f, "unknown batch format {fmt}"),
            DecodeError::UnknownType(tag) => write!(f, "unknown record type {tag:#06x}"),
            DecodeError::UnsupportedVersion { record, version } => {
                write!(f, "record type {record:#06x} has unknown version {version}")
            }
            DecodeError::BatchTooLarge => f.write_str("the batch is larger than the limit"),
            DecodeError::CountMismatch => f.write_str("the record count does not match the header"),
            DecodeError::SseqGap => f.write_str("a record's sseq does not follow the one before"),
            DecodeError::Invalid(field) => write!(f, "invalid value for {field}"),
            DecodeError::SealBroken => f.write_str("the sealed payload does not open"),
        }
    }
}

impl core::error::Error for DecodeError {}

/// Why a value cannot be encoded.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum EncodeError {
    /// A length does not fit the width the format gives it. The text names the field.
    TooLong(&'static str),
    /// The batch would pass [`BATCH_BYTES_MAX`](crate::BATCH_BYTES_MAX).
    BatchFull,
    /// The sequence number or the record count is exhausted.
    Exhausted,
}

impl fmt::Display for EncodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            EncodeError::TooLong(field) => write!(f, "{field} is too long for the format"),
            EncodeError::BatchFull => f.write_str("the batch is full"),
            EncodeError::Exhausted => f.write_str("a counter is exhausted"),
        }
    }
}

impl core::error::Error for EncodeError {}

/// Appends fixed-width little-endian values to a buffer.
#[derive(Debug, Default)]
pub struct Writer {
    buf: Vec<u8>,
}

impl Writer {
    /// An empty writer.
    #[must_use]
    pub fn new() -> Writer {
        Writer { buf: Vec::new() }
    }

    /// A writer that continues `buf`.
    #[must_use]
    pub fn from_vec(buf: Vec<u8>) -> Writer {
        Writer { buf }
    }

    /// The bytes written so far.
    #[must_use]
    pub fn as_slice(&self) -> &[u8] {
        &self.buf
    }

    /// The number of bytes written so far.
    #[must_use]
    pub fn len(&self) -> usize {
        self.buf.len()
    }

    /// Whether nothing was written.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.buf.is_empty()
    }

    /// The buffer.
    #[must_use]
    pub fn into_vec(self) -> Vec<u8> {
        self.buf
    }

    /// One byte.
    pub fn u8(&mut self, value: u8) {
        self.buf.push(value);
    }

    /// A boolean as one byte, 0 or 1.
    pub fn bool(&mut self, value: bool) {
        self.buf.push(u8::from(value));
    }

    /// Two bytes.
    pub fn u16(&mut self, value: u16) {
        self.buf.extend_from_slice(&value.to_le_bytes());
    }

    /// Four bytes.
    pub fn u32(&mut self, value: u32) {
        self.buf.extend_from_slice(&value.to_le_bytes());
    }

    /// Eight bytes.
    pub fn u64(&mut self, value: u64) {
        self.buf.extend_from_slice(&value.to_le_bytes());
    }

    /// Bytes as they are, with no length.
    pub fn raw(&mut self, bytes: &[u8]) {
        self.buf.extend_from_slice(bytes);
    }

    /// A `u32` length, then the bytes.
    ///
    /// # Errors
    /// The length does not fit a `u32`.
    pub fn bytes(&mut self, field: &'static str, bytes: &[u8]) -> Result<(), EncodeError> {
        let len = u32::try_from(bytes.len()).map_err(|_| EncodeError::TooLong(field))?;
        self.u32(len);
        self.raw(bytes);
        Ok(())
    }

    /// A `u16` length, then the bytes: for names and other short strings.
    ///
    /// # Errors
    /// The length does not fit a `u16`.
    pub fn short_bytes(&mut self, field: &'static str, bytes: &[u8]) -> Result<(), EncodeError> {
        let len = u16::try_from(bytes.len()).map_err(|_| EncodeError::TooLong(field))?;
        self.u16(len);
        self.raw(bytes);
        Ok(())
    }
}

/// Reads fixed-width little-endian values from a slice. Every read checks the bounds, and no
/// read allocates more than the input holds.
#[derive(Clone, Debug)]
pub struct Reader<'a> {
    rest: &'a [u8],
}

impl<'a> Reader<'a> {
    /// A reader at the start of `bytes`.
    #[must_use]
    pub fn new(bytes: &'a [u8]) -> Reader<'a> {
        Reader { rest: bytes }
    }

    /// The bytes not read yet.
    #[must_use]
    pub fn remaining(&self) -> usize {
        self.rest.len()
    }

    /// Succeeds only when every byte was read.
    ///
    /// # Errors
    /// [`DecodeError::TrailingBytes`] when bytes are left.
    pub fn finish(self) -> Result<(), DecodeError> {
        if self.rest.is_empty() { Ok(()) } else { Err(DecodeError::TrailingBytes) }
    }

    /// The next `len` bytes.
    ///
    /// # Errors
    /// [`DecodeError::Truncated`] when fewer are left.
    pub fn raw(&mut self, len: usize) -> Result<&'a [u8], DecodeError> {
        let (head, tail) = self.rest.split_at_checked(len).ok_or(DecodeError::Truncated)?;
        self.rest = tail;
        Ok(head)
    }

    /// The next `N` bytes as an array.
    ///
    /// # Errors
    /// [`DecodeError::Truncated`] when fewer are left.
    pub fn array<const N: usize>(&mut self) -> Result<[u8; N], DecodeError> {
        let bytes = self.raw(N)?;
        <[u8; N]>::try_from(bytes).map_err(|_| DecodeError::Truncated)
    }

    /// One byte.
    ///
    /// # Errors
    /// [`DecodeError::Truncated`].
    pub fn u8(&mut self) -> Result<u8, DecodeError> {
        Ok(self.array::<1>()?[0])
    }

    /// A boolean: one byte that is 0 or 1.
    ///
    /// # Errors
    /// [`DecodeError::Truncated`], or [`DecodeError::Invalid`] for any other byte.
    pub fn bool(&mut self, field: &'static str) -> Result<bool, DecodeError> {
        match self.u8()? {
            0 => Ok(false),
            1 => Ok(true),
            _ => Err(DecodeError::Invalid(field)),
        }
    }

    /// Two bytes.
    ///
    /// # Errors
    /// [`DecodeError::Truncated`].
    pub fn u16(&mut self) -> Result<u16, DecodeError> {
        Ok(u16::from_le_bytes(self.array()?))
    }

    /// Four bytes.
    ///
    /// # Errors
    /// [`DecodeError::Truncated`].
    pub fn u32(&mut self) -> Result<u32, DecodeError> {
        Ok(u32::from_le_bytes(self.array()?))
    }

    /// Eight bytes.
    ///
    /// # Errors
    /// [`DecodeError::Truncated`].
    pub fn u64(&mut self) -> Result<u64, DecodeError> {
        Ok(u64::from_le_bytes(self.array()?))
    }

    /// A `u32` length, then that many bytes.
    ///
    /// # Errors
    /// [`DecodeError::Truncated`].
    pub fn bytes(&mut self) -> Result<&'a [u8], DecodeError> {
        let len = self.u32()? as usize;
        self.raw(len)
    }

    /// A `u16` length, then that many bytes.
    ///
    /// # Errors
    /// [`DecodeError::Truncated`].
    pub fn short_bytes(&mut self) -> Result<&'a [u8], DecodeError> {
        let len = usize::from(self.u16()?);
        self.raw(len)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn values_round_trip_in_order() {
        let mut w = Writer::new();
        w.u8(7);
        w.bool(true);
        w.u16(0x0102);
        w.u32(0x0304_0506);
        w.u64(0x0708_090a_0b0c_0d0e);
        w.bytes("body", b"hello").expect("short");
        w.short_bytes("name", b"x").expect("short");
        let bytes = w.into_vec();
        // Little-endian, fixed width.
        assert_eq!(&bytes[2..4], &[0x02, 0x01]);

        let mut r = Reader::new(&bytes);
        assert_eq!(r.u8(), Ok(7));
        assert_eq!(r.bool("flag"), Ok(true));
        assert_eq!(r.u16(), Ok(0x0102));
        assert_eq!(r.u32(), Ok(0x0304_0506));
        assert_eq!(r.u64(), Ok(0x0708_090a_0b0c_0d0e));
        assert_eq!(r.bytes(), Ok(&b"hello"[..]));
        assert_eq!(r.short_bytes(), Ok(&b"x"[..]));
        assert_eq!(r.finish(), Ok(()));
    }

    #[test]
    fn short_input_and_leftovers_are_errors() {
        let mut r = Reader::new(&[1, 2, 3]);
        assert_eq!(r.u32(), Err(DecodeError::Truncated));
        // A length that promises more than the input holds reads nothing.
        let mut r = Reader::new(&[0xff, 0xff, 0xff, 0xff, 1]);
        assert_eq!(r.bytes(), Err(DecodeError::Truncated));
        let mut r = Reader::new(&[2]);
        assert_eq!(r.bool("flag"), Err(DecodeError::Invalid("flag")));
        assert_eq!(Reader::new(&[0]).finish(), Err(DecodeError::TrailingBytes));
    }
}
