//! The density benchmark of M0.4: many aprocs, parked, and a random 1% of them woken.
//!
//! ```sh
//! cargo run --release -p ember-kernel --example density -- 1000000 park
//! cargo run --release -p ember-kernel --example density -- 1000000 hot
//! ```
//!
//! - `park` parks each aproc soon after it is created, as a cell under memory pressure
//!   does, so the process never holds them all in memory at once.
//! - `hot` keeps every aproc in memory, for comparison.
//!
//! It prints the resident memory each aproc added, and how long a wake takes: a message to
//! a parked aproc, from the call to the staged record.
//!
//! What it does not measure yet: the records stay in memory (`RamPark`), so a wake here is
//! a wake from memory. The `wake_p99` gate is about a wake from disk.

use std::process::Command;
use std::time::Instant;

use ember_kernel::kernel::{CreateRequest, Created, Incoming, Kernel, KernelConfig, Posted};
use ember_types::keys;
use ember_types::{Apid, MsgSource, SchedClass, Text};
use inf_foundation::time::Nanos;

const TENANT: u32 = 7;
/// Records sealed into one batch.
const BATCH: usize = 512;

/// The resident set of this process, in bytes.
fn resident() -> u64 {
    let pid = std::process::id().to_string();
    let out = Command::new("ps").args(["-o", "rss=", "-p", &pid]).output();
    let kib = out
        .ok()
        .and_then(|out| String::from_utf8(out.stdout).ok())
        .and_then(|text| text.trim().parse::<u64>().ok())
        .unwrap_or(0);
    kib * 1024
}

/// Makes what is staged durable, as a log would, and drops what the kernel releases.
fn commit(kernel: &mut Kernel, now: u64) {
    if let Some(batch) = kernel.seal(Nanos(now)) {
        kernel.on_durable(batch.sseq_last);
    }
    drop(kernel.take_outbound());
}

fn main() {
    let mut args = std::env::args().skip(1);
    let count: usize = args.next().and_then(|n| n.parse().ok()).unwrap_or(100_000);
    let park = args.next().is_none_or(|mode| mode != "hot");

    let mut config = KernelConfig::dev(1);
    config.park_after = 0;
    config.hot_aprocs = if park { 0 } else { usize::MAX };
    let mut kernel = Kernel::new(config);
    let mut now = 1_000_000_000_u64;

    let request = |index: usize| CreateRequest {
        tenant: TENANT,
        key: keys::idempotency_hash(&(index as u64).to_le_bytes()),
        body_hash: keys::body_hash(b"create"),
        agent: Text::new("support").unwrap_or_default(),
        agent_version: 1,
        class: SchedClass::Int,
        budget_tokens: 100_000,
    };

    // The harness keeps every id. Its memory is touched before the first measurement, so
    // it is not counted as the kernel's.
    let Created::New(first) = kernel.create(Nanos(now), request(0)) else {
        eprintln!("the first create failed");
        return;
    };
    let mut apids: Vec<Apid> = vec![first; count];
    commit(&mut kernel, now);
    let before = resident();

    let started = Instant::now();
    for (index, slot) in apids.iter_mut().enumerate().skip(1) {
        let Created::New(apid) = kernel.create(Nanos(now), request(index)) else {
            eprintln!("create {index} failed");
            return;
        };
        *slot = apid;
        if index % BATCH == 0 {
            now += 1_000_000;
            commit(&mut kernel, now);
            kernel.park(Nanos(now), BATCH * 2);
        }
    }
    now += 1_000_000;
    commit(&mut kernel, now);
    while park && kernel.park(Nanos(now), 65_536) > 0 {}
    let created_in = started.elapsed();
    let (hot, parked) = kernel.residency();
    let added = resident().saturating_sub(before);

    println!("aprocs {count} | in memory {hot} | parked {parked} | created in {created_in:.2?}");
    println!(
        "resident memory added: {:.1} MiB, {} bytes per aproc",
        added as f64 / 1_048_576.0,
        added / count as u64
    );
    if kernel.failed() {
        eprintln!("the kernel stopped");
        return;
    }

    // Wake a random 1%: one message each.
    let wakes = (count / 100).max(1);
    let mut state = 0x9E37_79B9_7F4A_7C15_u64;
    let mut times = Vec::with_capacity(wakes);
    for wake in 0..wakes {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        let apid = apids[(state % count as u64) as usize];
        let message = Incoming {
            msg_id: keys::idempotency_hash(&(wake as u64).to_be_bytes()),
            source: MsgSource::Client,
            sender: None,
            tokens: 100,
            body: b"wake up".to_vec(),
        };
        let started = Instant::now();
        let posted = kernel.post(Nanos(now), apid, message);
        times.push(started.elapsed());
        if !matches!(posted, Posted::Accepted { .. }) {
            eprintln!("wake {wake} was answered {posted:?}");
            return;
        }
        if wake % BATCH == 0 {
            now += 1_000_000;
            commit(&mut kernel, now);
        }
    }
    times.sort_unstable();
    let at = |per_mille: usize| times[(times.len() - 1) * per_mille / 1000];
    let stats = kernel.stats();
    println!(
        "wakes {wakes} | brought back from the store {} | p50 {:.1?} | p99 {:.1?} | max {:.1?}",
        stats.hydrations,
        at(500),
        at(990),
        at(1000)
    );
}
