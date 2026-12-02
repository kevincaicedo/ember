//! The M0.1 seam spike, run over many seeds.
//!
//! A failure prints the seed. `run_spike(seed, options)` with the same options replays it.

use ember_sim::{SpikeOptions, SpikeReport, run_spike};

fn failures(reports: impl Iterator<Item = SpikeReport>) -> Vec<String> {
    reports
        .filter(|report| !report.violations.is_empty())
        .map(|report| format!("seed {}: {}", report.seed, report.violations.join("; ")))
        .collect()
}

#[test]
fn acked_turns_survive_a_power_cut_at_any_iteration() {
    let options = SpikeOptions::new(true);
    let reports: Vec<SpikeReport> = (0..2_000).map(|seed| run_spike(seed, options)).collect();
    // The scenario must really cut the power mid-run, with turns still unacknowledged and
    // with unsynced bytes for the disk to tear, or the check below proves nothing.
    let crashed = reports.iter().filter(|report| report.crashed_at.is_some()).count();
    let mid_turn = reports
        .iter()
        .filter(|report| report.crashed_at.is_some() && report.slices as usize > report.acked)
        .count();
    let torn = reports.iter().filter(|report| report.torn_bytes > 0).count();
    assert!(crashed > 1_200, "only {crashed} of 2,000 runs lost power before they finished");
    assert!(mid_turn > 600, "only {mid_turn} of 2,000 cuts had a turn not yet acknowledged");
    assert!(torn > 50, "only {torn} of 2,000 cuts left a torn tail for recovery to cut");
    let failed = failures(reports.into_iter());
    assert!(failed.is_empty(), "{} seeds failed, first: {}", failed.len(), failed[0]);
}

#[test]
fn every_message_is_acknowledged_once_when_the_run_finishes() {
    let options = SpikeOptions::new(false);
    let mut slept = 0;
    let mut reports = Vec::new();
    for seed in 0..500 {
        let report = run_spike(seed, options);
        assert_eq!(report.crashed_at, None);
        if report.violations.is_empty() {
            assert_eq!(report.acked, report.posted, "seed {seed}");
            assert_eq!(report.recovered, report.posted, "seed {seed}");
            assert_eq!(report.slices as usize, report.posted, "seed {seed}");
            assert_eq!(report.torn_bytes, 0, "seed {seed}");
        }
        slept += u64::from(report.loop_timer_fires > 0);
        reports.push(report);
    }
    let failed = failures(reports.into_iter());
    assert!(failed.is_empty(), "{} seeds failed, first: {}", failed.len(), failed[0]);
    // The scenario must exercise the timer seam, or the sleep check proves nothing.
    assert!(slept > 400, "only {slept} of 500 runs fired the loop timer");
}

#[test]
fn a_write_error_stops_the_plane_and_nothing_more_is_acknowledged() {
    let mut options = SpikeOptions::new(false);
    options.write_fault = true;
    let reports: Vec<SpikeReport> = (0..500).map(|seed| run_spike(seed, options)).collect();
    let stopped = reports.iter().filter(|report| report.stopped_on_fault).count();
    assert!(stopped > 400, "only {stopped} of 500 runs hit the injected write error");
    // A stopped run acknowledged less than it was given, and never more than it made durable.
    assert!(reports.iter().filter(|r| r.stopped_on_fault).all(|r| r.acked < r.posted));
    let failed = failures(reports.into_iter());
    assert!(failed.is_empty(), "{} seeds failed, first: {}", failed.len(), failed[0]);
}

#[test]
fn the_same_seed_gives_the_same_trace() {
    for crash in [false, true] {
        let options = SpikeOptions::new(crash);
        for seed in 0..300 {
            let first = run_spike(seed, options);
            let second = run_spike(seed, options);
            assert_eq!(first.trace_hash, second.trace_hash, "seed {seed}, crash {crash}");
            assert_eq!(first.iterations, second.iterations, "seed {seed}, crash {crash}");
        }
    }
}

#[test]
fn different_seeds_give_different_runs() {
    let hashes: std::collections::BTreeSet<u64> =
        (0..100).map(|seed| run_spike(seed, SpikeOptions::new(false)).trace_hash).collect();
    assert!(hashes.len() > 95, "only {} distinct traces in 100 seeds", hashes.len());
}

/// The planted bug: acknowledge before the frame is durable. The acked-means-durable check
/// must catch it within 1,000 seeds, or the check is not checking.
#[cfg(feature = "canary")]
#[test]
fn canary_ack_before_durable_turns_the_check_red() {
    use ember_kernel::Canary;

    let mut options = SpikeOptions::new(true);
    options.canary = Some(Canary::AckBeforeDurable);
    let caught = (0..1_000)
        .map(|seed| run_spike(seed, options))
        .filter(|report| report.violations.iter().any(|v| v.starts_with("acked but not durable")))
        .count();
    assert!(caught > 0, "the planted bug was not caught in 1,000 seeds");
    println!("canary caught in {caught} of 1,000 seeds");
}
