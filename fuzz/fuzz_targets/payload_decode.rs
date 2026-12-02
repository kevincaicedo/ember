//! A record payload must decode any bytes without a panic, and what decodes must encode
//! back to the same bytes: every value has one byte form.
//!
//! Run with `cargo +nightly fuzz run payload_decode`.
#![no_main]

use ember_types::{PAYLOAD_V1, Payload, RecordType};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Some((&pick, bytes)) = data.split_first() else { return };
    let record = RecordType::ALL[usize::from(pick) % RecordType::ALL.len()];
    if let Ok(payload) = Payload::decode(record, PAYLOAD_V1, bytes) {
        assert_eq!(payload.record_type(), record);
        assert_eq!(payload.encode().expect("a decoded payload is in range"), bytes);
    }
});
