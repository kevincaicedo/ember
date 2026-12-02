//! The HTTP/1.1 parser must take any bytes without a panic (gate `http_parser_fuzz`),
//! and must give the same requests however the bytes are split.
//!
//! Run with `cargo +nightly fuzz run http_parse`.
#![no_main]

use ember_edge::{Limits, Progress, Request, RequestReader};
use libfuzzer_sys::fuzz_target;

fn read(chunks: &[&[u8]]) -> (Vec<Request>, bool) {
    let limits = Limits { request_line: 256, header_block: 1024, headers: 16, body: 512 };
    let mut reader = RequestReader::new(limits);
    let mut requests = Vec::new();
    for chunk in chunks {
        reader.push(chunk);
        loop {
            match reader.next() {
                Ok(Progress::Request(request)) => requests.push(request),
                Ok(Progress::NeedMore) => break,
                Ok(Progress::SendContinue) => {}
                Err(_) => return (requests, true),
            }
        }
    }
    (requests, false)
}

fuzz_target!(|data: &[u8]| {
    let Some((&split, bytes)) = data.split_first() else { return };
    let whole = read(&[bytes]);
    let at = usize::from(split) % (bytes.len() + 1);
    let halves = read(&[&bytes[..at], &bytes[at..]]);
    // The same bytes give the same requests and the same verdict, whole or in two pieces.
    assert_eq!(whole, halves);
});
