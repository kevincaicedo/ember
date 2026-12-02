//! The payload of one `EngineBatch`: a shard header and its records (ADR-0004 D2, D3).
//!
//! ```text
//! EngineBatch.bytes = ShardHeader { fmt: u16, sseq_first: u64, count: u32,
//!                                   prev_hash: [u8; 32], key_id: u32 }   // 50 bytes
//!                     + records: [Record]
//! ```
//!
//! One batch holds the records one shard staged in one loop iteration. InfinityDB's frame
//! carries the batch, its CRC and its durability; Ember has no frame format of its own.

use crate::codec::{DecodeError, EncodeError, Reader, Writer};
use crate::record::{RECORD_HEADER_BYTES, RecordHeader, RecordType, SKIPPABLE};

/// The batch format this crate writes.
pub const BATCH_FORMAT_V1: u16 = 1;
/// The size of the shard header.
pub const SHARD_HEADER_BYTES: usize = 50;
/// The largest batch a reader accepts and a writer builds: InfinityDB's largest staging
/// buffer (ADR-0004, Context).
pub const BATCH_BYTES_MAX: usize = 64 << 20;
/// The size of a hash in the shard's chain.
pub const HASH_BYTES: usize = 32;

/// A hash in a shard's chain.
pub type Hash32 = [u8; HASH_BYTES];

/// The 50 bytes in front of a batch's records.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct ShardHeader {
    /// The batch format version.
    pub fmt: u16,
    /// The `sseq` of the batch's first record.
    pub sseq_first: u64,
    /// The number of records.
    pub count: u32,
    /// The chain hash of the shard's previous batch, or the genesis hash.
    pub prev_hash: Hash32,
    /// The key generation the batch's sealed payloads use.
    pub key_id: u32,
}

impl ShardHeader {
    fn encode(&self, out: &mut Writer) {
        out.u16(self.fmt);
        out.u64(self.sseq_first);
        out.u32(self.count);
        out.raw(&self.prev_hash);
        out.u32(self.key_id);
    }

    fn decode(input: &mut Reader<'_>) -> Result<ShardHeader, DecodeError> {
        Ok(ShardHeader {
            fmt: input.u16()?,
            sseq_first: input.u64()?,
            count: input.u32()?,
            prev_hash: input.array()?,
            key_id: input.u32()?,
        })
    }
}

/// Builds one batch. `sseq` values are assigned here, at seal, in push order.
#[derive(Debug)]
pub struct BatchWriter {
    out: Writer,
    sseq_first: u64,
    count: u32,
}

/// Where the record count sits in the shard header.
const COUNT_AT: usize = 2 + 8;

impl BatchWriter {
    /// A batch whose first record takes `sseq_first`, chained after `prev_hash`.
    #[must_use]
    pub fn new(sseq_first: u64, prev_hash: Hash32, key_id: u32) -> BatchWriter {
        let mut out = Writer::new();
        ShardHeader { fmt: BATCH_FORMAT_V1, sseq_first, count: 0, prev_hash, key_id }
            .encode(&mut out);
        BatchWriter { out, sseq_first, count: 0 }
    }

    /// The `sseq` the next pushed record takes. A caller that seals a payload needs it
    /// before the push, because the position is part of the seal.
    ///
    /// # Errors
    /// [`EncodeError::Exhausted`] when the sequence would pass `u64::MAX`.
    pub fn next_sseq(&self) -> Result<u64, EncodeError> {
        self.sseq_first.checked_add(u64::from(self.count)).ok_or(EncodeError::Exhausted)
    }

    /// The number of records pushed.
    #[must_use]
    pub fn count(&self) -> u32 {
        self.count
    }

    /// The batch's size so far.
    #[must_use]
    pub fn len(&self) -> usize {
        self.out.len()
    }

    /// Whether no record was pushed.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.count == 0
    }

    /// Appends one record whose payload is already in its final form, sealed if its type
    /// is. Returns the record's `sseq`.
    ///
    /// # Errors
    /// The payload does not fit a `u32`, the batch would pass [`BATCH_BYTES_MAX`], or a
    /// counter is exhausted. Nothing is appended on error.
    pub fn push(
        &mut self,
        record: RecordType,
        ver: u8,
        tenant: u32,
        payload: &[u8],
    ) -> Result<u64, EncodeError> {
        let sseq = self.next_sseq()?;
        let len = u32::try_from(payload.len()).map_err(|_| EncodeError::TooLong("payload"))?;
        let count = self.count.checked_add(1).ok_or(EncodeError::Exhausted)?;
        if self.out.len() + RECORD_HEADER_BYTES + payload.len() > BATCH_BYTES_MAX {
            return Err(EncodeError::BatchFull);
        }
        RecordHeader { type_field: record.tag(), ver, len, tenant, sseq }.encode(&mut self.out);
        self.out.raw(payload);
        self.count = count;
        Ok(sseq)
    }

    /// The finished batch: the bytes that become `EngineBatch.bytes`.
    #[must_use]
    pub fn finish(self) -> Vec<u8> {
        let mut bytes = self.out.into_vec();
        bytes[COUNT_AT..COUNT_AT + 4].copy_from_slice(&self.count.to_le_bytes());
        bytes
    }
}

/// One record inside a checked batch.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct RecordView<'a> {
    /// The plaintext header.
    pub header: RecordHeader,
    /// The payload as written: sealed if the type is.
    pub payload: &'a [u8],
}

/// A batch that passed every structural check: a known format, exactly `count` records,
/// `sseq` values with no gap, every length inside the batch, no byte left over, and no
/// unknown type that is not skippable.
#[derive(Copy, Clone, Debug)]
pub struct BatchView<'a> {
    header: ShardHeader,
    bytes: &'a [u8],
}

impl<'a> BatchView<'a> {
    /// Checks `bytes` as one batch.
    ///
    /// # Errors
    /// The first structural problem found. A batch that fails here must not be used: the
    /// caller stops, or refetches the batch from another member (ADR-0004, Correctness).
    pub fn parse(bytes: &'a [u8]) -> Result<BatchView<'a>, DecodeError> {
        if bytes.len() > BATCH_BYTES_MAX {
            return Err(DecodeError::BatchTooLarge);
        }
        let mut input = Reader::new(bytes);
        let header = ShardHeader::decode(&mut input)?;
        if header.fmt != BATCH_FORMAT_V1 {
            return Err(DecodeError::UnsupportedFormat(header.fmt));
        }
        let mut expected = header.sseq_first;
        for index in 0..header.count {
            let record = RecordHeader::decode(&mut input)?;
            if record.record_type().is_none() && !record.is_skippable() {
                return Err(DecodeError::UnknownType(record.type_field));
            }
            if record.sseq != expected {
                return Err(DecodeError::SseqGap);
            }
            input.raw(record.len as usize)?;
            if index + 1 < header.count {
                expected = expected.checked_add(1).ok_or(DecodeError::SseqGap)?;
            }
        }
        if input.remaining() != 0 {
            return Err(DecodeError::CountMismatch);
        }
        Ok(BatchView { header, bytes })
    }

    /// The shard header.
    #[must_use]
    pub fn header(&self) -> &ShardHeader {
        &self.header
    }

    /// The whole batch, as written.
    #[must_use]
    pub fn bytes(&self) -> &'a [u8] {
        self.bytes
    }

    /// The `sseq` of the last record, or `None` for a batch with no record.
    #[must_use]
    pub fn sseq_last(&self) -> Option<u64> {
        (self.header.count > 0).then(|| self.header.sseq_first + u64::from(self.header.count - 1))
    }

    /// The records, in order. Records of an unknown skippable type are included: their
    /// [`RecordHeader::record_type`] is `None`.
    #[must_use]
    pub fn records(&self) -> Records<'a> {
        Records { input: Reader::new(&self.bytes[SHARD_HEADER_BYTES..]), left: self.header.count }
    }

    /// This batch's hash in its shard's chain: what the next batch's header carries as
    /// `prev_hash` (ADR-0004 D3).
    ///
    /// ```text
    /// BLAKE3(prev_hash ‖ shard ‖ owner_epoch ‖ sseq_first ‖ count ‖ the batch as written)
    /// ```
    ///
    /// `shard` and `owner_epoch` come from the `EngineBatch` that carries the batch.
    #[must_use]
    pub fn chain_hash(&self, shard: u32, owner_epoch: u64) -> Hash32 {
        let mut hasher = blake3::Hasher::new();
        hasher.update(&self.header.prev_hash);
        hasher.update(&shard.to_le_bytes());
        hasher.update(&owner_epoch.to_le_bytes());
        hasher.update(&self.header.sseq_first.to_le_bytes());
        hasher.update(&self.header.count.to_le_bytes());
        hasher.update(self.bytes);
        *hasher.finalize().as_bytes()
    }
}

/// The records of a checked batch.
#[derive(Clone, Debug)]
pub struct Records<'a> {
    input: Reader<'a>,
    left: u32,
}

impl<'a> Iterator for Records<'a> {
    type Item = RecordView<'a>;

    fn next(&mut self) -> Option<RecordView<'a>> {
        if self.left == 0 {
            return None;
        }
        self.left -= 1;
        // `BatchView::parse` walked these same bytes, so neither read can fail.
        let header = RecordHeader::decode(&mut self.input).ok()?;
        let payload = self.input.raw(header.len as usize).ok()?;
        Some(RecordView { header, payload })
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        (self.left as usize, Some(self.left as usize))
    }
}

impl ExactSizeIterator for Records<'_> {}

/// The size of a fleet identifier.
pub const FLEET_ID_BYTES: usize = 16;

/// The `prev_hash` of a shard's first batch (ADR-0004 D3).
///
/// ```text
/// BLAKE3("ember-shard-genesis" ‖ fleet_id ‖ group ‖ shard)
/// ```
///
/// `shard` is the shard's index inside `group`, not the `shard_id` of ADR-0005.
#[must_use]
pub fn genesis_hash(fleet_id: &[u8; FLEET_ID_BYTES], group: u16, shard: u16) -> Hash32 {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"ember-shard-genesis");
    hasher.update(fleet_id);
    hasher.update(&group.to_le_bytes());
    hasher.update(&shard.to_le_bytes());
    *hasher.finalize().as_bytes()
}

/// The `shard` field of an `EngineBatch` (ADR-0005 D1): the group in the high half, the
/// shard's index inside the group in the low half.
#[must_use]
pub const fn shard_id(group: u16, shard: u16) -> u32 {
    ((group as u32) << 16) | shard as u32
}

/// A record type field for an advisory record that old readers may skip.
#[must_use]
pub const fn skippable(tag: u16) -> u16 {
    tag | SKIPPABLE
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    const FLEET: [u8; FLEET_ID_BYTES] = [9; FLEET_ID_BYTES];

    fn two_records() -> Vec<u8> {
        let mut batch = BatchWriter::new(100, genesis_hash(&FLEET, 1, 2), 7);
        assert_eq!(batch.next_sseq(), Ok(100));
        assert_eq!(batch.push(RecordType::Msg, 1, 5, b"hello"), Ok(100));
        assert_eq!(batch.push(RecordType::Fence, 1, 0, b""), Ok(101));
        batch.finish()
    }

    #[test]
    fn a_batch_round_trips() {
        let bytes = two_records();
        assert_eq!(bytes.len(), SHARD_HEADER_BYTES + 2 * RECORD_HEADER_BYTES + 5);
        let view = BatchView::parse(&bytes).expect("a valid batch");
        assert_eq!(
            *view.header(),
            ShardHeader {
                fmt: BATCH_FORMAT_V1,
                sseq_first: 100,
                count: 2,
                prev_hash: genesis_hash(&FLEET, 1, 2),
                key_id: 7,
            }
        );
        assert_eq!(view.sseq_last(), Some(101));
        let records: Vec<RecordView<'_>> = view.records().collect();
        assert_eq!(records.len(), 2);
        assert_eq!(records[0].header.record_type(), Some(RecordType::Msg));
        assert_eq!(records[0].header.tenant, 5);
        assert_eq!(records[0].header.sseq, 100);
        assert_eq!(records[0].payload, b"hello");
        assert_eq!(records[1].header.record_type(), Some(RecordType::Fence));
        assert_eq!(records[1].header.sseq, 101);
        assert_eq!(records[1].payload, b"");
    }

    #[test]
    fn an_empty_batch_is_the_header_alone() {
        let bytes = BatchWriter::new(1, [0; HASH_BYTES], 0).finish();
        assert_eq!(bytes.len(), SHARD_HEADER_BYTES);
        let view = BatchView::parse(&bytes).expect("a valid batch");
        assert_eq!(view.records().len(), 0);
        assert_eq!(view.sseq_last(), None);
    }

    #[test]
    fn the_chain_links_batches_and_notices_any_change() {
        let shard = shard_id(1, 2);
        let first = two_records();
        let first_view = BatchView::parse(&first).expect("valid");
        let link = first_view.chain_hash(shard, 3);

        let mut second = BatchWriter::new(102, link, 7);
        second.push(RecordType::Turn, 1, 5, b"out").expect("fits");
        let second = second.finish();
        let second_view = BatchView::parse(&second).expect("valid");
        assert_eq!(second_view.header().prev_hash, link);
        assert_ne!(second_view.chain_hash(shard, 3), link);

        // The hash covers the shard, the owner epoch and every byte of the batch.
        assert_ne!(first_view.chain_hash(shard + 1, 3), link);
        assert_ne!(first_view.chain_hash(shard, 4), link);
        for index in 0..first.len() {
            let mut changed = first.clone();
            changed[index] ^= 1;
            if let Ok(view) = BatchView::parse(&changed) {
                assert_ne!(view.chain_hash(shard, 3), link, "byte {index}");
            }
        }
    }

    #[test]
    fn genesis_depends_on_fleet_group_and_shard() {
        let base = genesis_hash(&FLEET, 1, 2);
        assert_ne!(base, genesis_hash(&[8; FLEET_ID_BYTES], 1, 2));
        assert_ne!(base, genesis_hash(&FLEET, 2, 2));
        assert_ne!(base, genesis_hash(&FLEET, 1, 3));
        assert_eq!(base, genesis_hash(&FLEET, 1, 2));
        assert_eq!(shard_id(1, 2), 0x0001_0002);
    }

    #[test]
    fn broken_batches_are_refused() {
        let good = two_records();
        let type_at = SHARD_HEADER_BYTES;
        let sseq_at = SHARD_HEADER_BYTES + 2 + 1 + 4 + 4;

        let mut unknown_format = good.clone();
        unknown_format[0] = 2;
        assert_eq!(
            BatchView::parse(&unknown_format).err(),
            Some(DecodeError::UnsupportedFormat(2))
        );

        let mut unknown_type = good.clone();
        unknown_type[type_at..type_at + 2].copy_from_slice(&999u16.to_le_bytes());
        assert_eq!(BatchView::parse(&unknown_type).err(), Some(DecodeError::UnknownType(999)));

        let mut gap = good.clone();
        gap[sseq_at] = 99;
        assert_eq!(BatchView::parse(&gap).err(), Some(DecodeError::SseqGap));

        let mut extra = good.clone();
        extra.push(0);
        assert_eq!(BatchView::parse(&extra).err(), Some(DecodeError::CountMismatch));

        for cut in 0..good.len() {
            assert_eq!(
                BatchView::parse(&good[..cut]).err(),
                Some(DecodeError::Truncated),
                "cut at {cut}"
            );
        }

        let mut one_more = good.clone();
        one_more[COUNT_AT] = 3;
        assert_eq!(BatchView::parse(&one_more).err(), Some(DecodeError::Truncated));
        let mut one_less = good;
        one_less[COUNT_AT] = 1;
        assert_eq!(BatchView::parse(&one_less).err(), Some(DecodeError::CountMismatch));
    }

    #[test]
    fn an_unknown_type_marked_skippable_is_kept_and_has_no_type() {
        let mut bytes = two_records();
        let type_at = SHARD_HEADER_BYTES;
        bytes[type_at..type_at + 2].copy_from_slice(&skippable(999).to_le_bytes());
        let view = BatchView::parse(&bytes).expect("skippable records do not break a batch");
        let first = view.records().next().expect("two records");
        assert_eq!(first.header.record_type(), None);
        assert!(first.header.is_skippable());
        assert_eq!(first.payload, b"hello");
    }

    #[test]
    fn the_sequence_cannot_wrap() {
        let mut batch = BatchWriter::new(u64::MAX, [0; HASH_BYTES], 0);
        assert_eq!(batch.push(RecordType::Msg, 1, 1, b""), Ok(u64::MAX));
        assert_eq!(batch.push(RecordType::Msg, 1, 1, b""), Err(EncodeError::Exhausted));
        assert_eq!(batch.count(), 1);
        let bytes = batch.finish();
        assert_eq!(BatchView::parse(&bytes).map(|v| v.sseq_last()), Ok(Some(u64::MAX)));
    }

    fn any_type() -> impl Strategy<Value = RecordType> {
        (0..RecordType::ALL.len()).prop_map(|index| RecordType::ALL[index])
    }

    proptest! {
        #[test]
        fn any_batch_round_trips(
            sseq_first in 0..u64::MAX / 2,
            prev_hash in any::<[u8; HASH_BYTES]>(),
            key_id in any::<u32>(),
            records in proptest::collection::vec(
                (any_type(), any::<u8>(), any::<u32>(), proptest::collection::vec(any::<u8>(), 0..200)),
                0..40,
            ),
        ) {
            let mut batch = BatchWriter::new(sseq_first, prev_hash, key_id);
            for (record, ver, tenant, payload) in &records {
                batch.push(*record, *ver, *tenant, payload).expect("small records fit");
            }
            let bytes = batch.finish();
            let view = BatchView::parse(&bytes).expect("what the writer builds, the reader takes");
            prop_assert_eq!(view.header().count as usize, records.len());
            prop_assert_eq!(view.header().prev_hash, prev_hash);
            for (index, (read, written)) in view.records().zip(&records).enumerate() {
                prop_assert_eq!(read.header.record_type(), Some(written.0));
                prop_assert_eq!(read.header.ver, written.1);
                prop_assert_eq!(read.header.tenant, written.2);
                prop_assert_eq!(read.header.sseq, sseq_first + index as u64);
                prop_assert_eq!(read.payload, &written.3[..]);
            }
        }

        #[test]
        fn arbitrary_bytes_never_panic(bytes in proptest::collection::vec(any::<u8>(), 0..400)) {
            if let Ok(view) = BatchView::parse(&bytes) {
                // A batch that parses can be walked and hashed without a panic.
                prop_assert_eq!(view.records().count(), view.header().count as usize);
                let _ = view.chain_hash(0, 0);
            }
        }

        #[test]
        fn a_valid_batch_with_one_changed_byte_never_panics(
            index in 0usize..200,
            bit in 0u8..8,
        ) {
            let mut bytes = two_records();
            let index = index % bytes.len();
            bytes[index] ^= 1 << bit;
            if let Ok(view) = BatchView::parse(&bytes) {
                prop_assert_eq!(view.records().count(), view.header().count as usize);
            }
        }
    }
}
