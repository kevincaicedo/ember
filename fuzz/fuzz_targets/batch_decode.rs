//! The log decoder must take any bytes without a panic (gate `decoder_fuzz`).
//!
//! Run with `cargo +nightly fuzz run batch_decode`.
#![no_main]

use ember_types::{BatchView, KEY_BYTES, SealContext, open};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Ok(batch) = BatchView::parse(data) else { return };
    let header = *batch.header();
    let _ = batch.chain_hash(1, 1);
    let mut seen = 0u32;
    for record in batch.records() {
        seen += 1;
        // Opening with a fixed key almost always fails. It must fail cleanly.
        let context = SealContext {
            key_id: header.key_id,
            shard: 1,
            owner_epoch: 1,
            boot: 1,
            tenant: record.header.tenant,
            sseq: record.header.sseq,
            part: 0,
            type_field: record.header.type_field,
            ver: record.header.ver,
        };
        let _ = open(&[0x42; KEY_BYTES], &context, record.payload);
    }
    assert_eq!(seen, header.count);
});
