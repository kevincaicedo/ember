//! A whole kernel under faults, over many seeds.
//!
//! A failure prints the seed. `run_world(seed, options)` with the same options replays it.

use ember_sim::{WorldOptions, WorldReport, run_world};

fn failures(reports: &[WorldReport]) -> Vec<String> {
    reports
        .iter()
        .filter(|report| !report.violations.is_empty())
        .map(|report| format!("seed {}: {}", report.seed, report.violations.join("; ")))
        .collect()
}

fn assert_clean(reports: &[WorldReport]) {
    let failed = failures(reports);
    assert!(
        failed.is_empty(),
        "{} of {} seeds failed, first: {}",
        failed.len(),
        reports.len(),
        failed[0]
    );
}

#[test]
fn a_world_without_faults_keeps_every_oracle_green() {
    let reports: Vec<WorldReport> =
        (0..300).map(|seed| run_world(seed, WorldOptions::new(false))).collect();
    assert_clean(&reports);
    // The worlds must exercise what the oracles look at, or green proves nothing.
    let sum = |pick: fn(&WorldReport) -> u64| reports.iter().map(pick).sum::<u64>();
    assert!(sum(|r| r.turns as u64) > 3_000, "turns: {}", sum(|r| r.turns as u64));
    assert!(sum(|r| r.tool_sends) > 1_000, "tool sends: {}", sum(|r| r.tool_sends));
    assert!(sum(|r| r.held as u64) > 80, "held aprocs: {}", sum(|r| r.held as u64));
    assert!(
        sum(|r| r.dead_letters as u64) > 12,
        "dead letters: {}",
        sum(|r| r.dead_letters as u64)
    );
    assert!(reports.iter().filter(|r| r.aprocs > 3).count() > 100);
    assert!(reports.iter().all(|r| r.restarts == 0));
    // The walker read every world's log.
    assert_eq!(sum(|r| r.walks), 300);
    // Aprocs were parked, and half of them had to come back from the disk.
    assert!(sum(|r| r.parks) > 1_800, "parks: {}", sum(|r| r.parks));
    assert!(sum(|r| r.cold_reads) > 600, "cold reads: {}", sum(|r| r.cold_reads));
    assert!(sum(|r| r.arrivals_held) > 30, "messages held: {}", sum(|r| r.arrivals_held));
}

#[test]
fn power_cuts_and_restarts_keep_every_oracle_green() {
    let reports: Vec<WorldReport> =
        (0..600).map(|seed| run_world(seed, WorldOptions::new(true))).collect();
    assert_clean(&reports);
    let sum = |pick: fn(&WorldReport) -> u64| reports.iter().map(pick).sum::<u64>();
    assert!(sum(|r| u64::from(r.restarts)) > 400, "restarts: {}", sum(|r| u64::from(r.restarts)));
    assert!(sum(|r| r.resends) > 150, "effects sent again: {}", sum(|r| r.resends));
    assert!(
        sum(|r| u64::from(r.quiet_cuts)) > 35,
        "quiet cuts: {}",
        sum(|r| u64::from(r.quiet_cuts))
    );
    assert!(sum(|r| r.turns as u64) > 5_500, "turns: {}", sum(|r| r.turns as u64));
    // Answers from before a restart must reach the gate, or the gate is not tested.
    assert!(sum(|r| r.gate_drops) > 500, "gate drops: {}", sum(|r| r.gate_drops));
    // The walker read the log after every power cut, and once more at rest.
    let cuts = sum(|r| u64::from(r.restarts)) + sum(|r| u64::from(r.quiet_cuts));
    assert_eq!(sum(|r| r.walks), cuts + 600);
    assert!(sum(|r| r.parks) > 4_000, "parks: {}", sum(|r| r.parks));
    assert!(sum(|r| r.cold_reads) > 1_300, "cold reads: {}", sum(|r| r.cold_reads));
}

#[test]
fn the_same_seed_gives_the_same_world() {
    for crashes in [false, true] {
        for seed in 0..60 {
            let first = run_world(seed, WorldOptions::new(crashes));
            let second = run_world(seed, WorldOptions::new(crashes));
            assert_eq!(first.trace_hash, second.trace_hash, "seed {seed}, crashes {crashes}");
            assert_eq!(first.iterations, second.iterations, "seed {seed}, crashes {crashes}");
        }
    }
    let distinct: std::collections::BTreeSet<u64> =
        (0..60).map(|seed| run_world(seed, WorldOptions::new(true)).trace_hash).collect();
    assert!(distinct.len() > 57, "only {} distinct worlds in 60 seeds", distinct.len());
}

/// Each planted bug must turn its own oracle red within 400 seeds, or the oracle is not
/// checking.
#[cfg(feature = "canary")]
mod canaries {
    use ember_kernel::kernel::Planted;

    use super::*;

    fn caught(bug: Planted, oracle: &str, crashes: bool) -> usize {
        let mut options = WorldOptions::new(crashes);
        options.canary = Some(bug);
        let caught = (0..400)
            .map(|seed| run_world(seed, options))
            .filter(|report| {
                report.violations.iter().any(|violation| violation.starts_with(oracle))
            })
            .count();
        println!("canary {bug:?}: {oracle} red in {caught} of 400 seeds");
        caught
    }

    #[test]
    fn ack_before_durable_turns_o1_red() {
        assert!(caught(Planted::AckBeforeDurable, "O1", false) > 0);
    }

    #[test]
    fn send_before_intent_turns_o4_red() {
        assert!(caught(Planted::SendBeforeIntent, "O4", false) > 0);
    }

    #[test]
    fn no_charge_turns_o6_red() {
        assert!(caught(Planted::NoCharge, "O6", false) > 0);
    }

    #[test]
    fn an_unlogged_mutation_turns_o7_red() {
        assert!(caught(Planted::UnloggedMutation, "O7", true) > 0);
    }

    /// The kernel's own replay cannot see this one: the live path and recovery skip the
    /// charge alike. The walker reads the log without the kernel's code, so it can.
    #[test]
    fn no_charge_turns_the_walker_red() {
        assert!(caught(Planted::NoCharge, "O7", false) > 0);
    }

    #[test]
    fn a_cursor_without_a_turn_turns_o10_red() {
        assert!(caught(Planted::CursorWithoutTurn, "O10", false) > 0);
    }

    #[test]
    fn a_dropped_wake_turns_o13_red() {
        assert!(caught(Planted::DropWake, "O13", false) > 0);
    }

    #[test]
    fn a_parked_record_that_forgets_turns_o7_red() {
        assert!(caught(Planted::ParkForgets, "O7", false) > 0);
    }

    /// A timer, a tool result or a child's exit that arrives during a cold read and is
    /// dropped leaves an aproc waiting for ever.
    #[test]
    fn a_dropped_arrival_turns_o13_red() {
        assert!(caught(Planted::DropArrival, "O13", true) > 0);
    }

    /// The retry check: a request sent again must not happen again.
    #[test]
    fn a_forgotten_key_turns_the_retry_check_red() {
        assert!(caught(Planted::ForgetKeys, "RETRY", true) > 0);
    }

    /// The determinism check: a seed run twice must give the same trace. A map with a random
    /// hasher on the way out of the kernel must break that.
    #[test]
    fn a_random_order_changes_the_trace() {
        let mut options = WorldOptions::new(true);
        options.canary = Some(Planted::RandomOrder);
        let differ = (0..200)
            .filter(|&seed| {
                run_world(seed, options).trace_hash != run_world(seed, options).trace_hash
            })
            .count();
        println!("canary RandomOrder: the trace differs in {differ} of 200 seeds");
        assert!(differ > 0);
    }
}
