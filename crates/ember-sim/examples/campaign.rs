//! Runs many worlds on every core and reports what the oracles found.
//!
//! ```sh
//! cargo run --release -p ember-sim --example campaign -- --seeds 10000 --mode cuts
//! cargo run --release -p ember-sim --example campaign -- --seeds 1000 --twice
//! cargo run --release -p ember-sim --features canary --example campaign -- --canary no-charge
//! ```
//!
//! - `--first N` and `--seeds N` name the seeds: `N` worlds from seed `first` (0 and 1,000).
//! - `--mode cuts`, `calm` or `both`: with power cuts and restarts, without, or each seed in
//!   both (the default).
//! - `--twice` runs every world twice and counts the seeds whose traces differ.
//! - `--canary NAME` plants one bug. It needs the `canary` feature.
//!
//! The exit code is 1 when a world without a planted bug breaks an oracle or a trace differs,
//! and when a planted bug turns nothing red.

use std::collections::BTreeMap;
use std::process::ExitCode;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};

use ember_sim::{WorldOptions, WorldReport, run_world};

struct Args {
    first: u64,
    seeds: u64,
    modes: Vec<bool>,
    twice: bool,
    canary: Option<String>,
}

fn parse() -> Result<Args, String> {
    let mut args =
        Args { first: 0, seeds: 1_000, modes: vec![false, true], twice: false, canary: None };
    let mut words = std::env::args().skip(1);
    while let Some(word) = words.next() {
        let mut value = || words.next().ok_or(format!("{word} needs a value"));
        match word.as_str() {
            "--first" => args.first = value()?.parse().map_err(|_| "--first needs a number")?,
            "--seeds" => args.seeds = value()?.parse().map_err(|_| "--seeds needs a number")?,
            "--mode" => {
                args.modes = match value()?.as_str() {
                    "cuts" => vec![true],
                    "calm" => vec![false],
                    "both" => vec![false, true],
                    other => return Err(format!("unknown mode {other}")),
                }
            }
            "--twice" => args.twice = true,
            "--canary" => args.canary = Some(value()?),
            other => return Err(format!("unknown argument {other}")),
        }
    }
    Ok(args)
}

#[cfg(feature = "canary")]
fn plant(options: &mut WorldOptions, name: &str) -> Result<(), String> {
    use ember_kernel::kernel::Planted;
    options.canary = Some(match name {
        "ack-before-durable" => Planted::AckBeforeDurable,
        "send-before-intent" => Planted::SendBeforeIntent,
        "no-charge" => Planted::NoCharge,
        "unlogged-mutation" => Planted::UnloggedMutation,
        "cursor-without-turn" => Planted::CursorWithoutTurn,
        "drop-wake" => Planted::DropWake,
        "random-order" => Planted::RandomOrder,
        "park-forgets" => Planted::ParkForgets,
        "drop-arrival" => Planted::DropArrival,
        "forget-keys" => Planted::ForgetKeys,
        other => return Err(format!("unknown canary {other}")),
    });
    Ok(())
}

#[cfg(not(feature = "canary"))]
fn plant(_options: &mut WorldOptions, _name: &str) -> Result<(), String> {
    Err("--canary needs a build with `--features canary`".into())
}

#[derive(Default)]
struct Totals {
    worlds: u64,
    red: u64,
    by_oracle: BTreeMap<String, u64>,
    traces_differ: u64,
    restarts: u64,
    quiet_cuts: u64,
    turns: u64,
    walks: u64,
    parks: u64,
    cold_reads: u64,
    arrivals_held: u64,
    first_failures: Vec<String>,
}

impl Totals {
    fn add(&mut self, crashes: bool, report: &WorldReport, same_trace: bool) {
        self.worlds += 1;
        self.restarts += u64::from(report.restarts);
        self.quiet_cuts += u64::from(report.quiet_cuts);
        self.turns += report.turns as u64;
        self.walks += report.walks;
        self.parks += report.parks;
        self.cold_reads += report.cold_reads;
        self.arrivals_held += report.arrivals_held;
        if !same_trace {
            self.traces_differ += 1;
        }
        if report.violations.is_empty() {
            return;
        }
        self.red += 1;
        let mut oracles: Vec<&str> = report
            .violations
            .iter()
            .map(|violation| violation.split(':').next().unwrap_or("?"))
            .collect();
        oracles.sort_unstable();
        oracles.dedup();
        for oracle in oracles {
            *self.by_oracle.entry(oracle.to_owned()).or_insert(0) += 1;
        }
        if self.first_failures.len() < 10 {
            let mode = if crashes { "cuts" } else { "calm" };
            self.first_failures
                .push(format!("seed {} ({mode}): {}", report.seed, report.violations[0]));
        }
    }
}

fn main() -> ExitCode {
    let args = match parse() {
        Ok(args) => args,
        Err(error) => {
            eprintln!("{error}");
            return ExitCode::from(2);
        }
    };
    let mut jobs = Vec::new();
    for &crashes in &args.modes {
        let mut options = WorldOptions::new(crashes);
        if let Some(name) = &args.canary
            && let Err(error) = plant(&mut options, name)
        {
            eprintln!("{error}");
            return ExitCode::from(2);
        }
        jobs.push((crashes, options));
    }
    let threads = std::thread::available_parallelism().map_or(1, usize::from);
    let total = args.seeds * jobs.len() as u64;
    let next = AtomicU64::new(0);
    let totals = Mutex::new(Totals::default());
    std::thread::scope(|scope| {
        for _ in 0..threads {
            scope.spawn(|| {
                loop {
                    let job = next.fetch_add(1, Ordering::Relaxed);
                    if job >= total {
                        break;
                    }
                    let (crashes, options) = jobs[(job / args.seeds) as usize];
                    let seed = args.first + job % args.seeds;
                    let report = run_world(seed, options);
                    let same_trace =
                        !args.twice || run_world(seed, options).trace_hash == report.trace_hash;
                    let mut totals = totals.lock().unwrap_or_else(|poison| poison.into_inner());
                    totals.add(crashes, &report, same_trace);
                }
            });
        }
    });
    let totals = totals.into_inner().unwrap_or_else(|poison| poison.into_inner());

    let modes = match args.modes.as_slice() {
        [true] => "with power cuts",
        [false] => "without faults",
        _ => "without faults, then with power cuts",
    };
    println!(
        "seeds {}..{} {modes}, canary {}",
        args.first,
        args.first + args.seeds,
        args.canary.as_deref().unwrap_or("none")
    );
    println!(
        "worlds {} | red {} | restarts {} | quiet cuts {} | turns {} | walker comparisons {}",
        totals.worlds, totals.red, totals.restarts, totals.quiet_cuts, totals.turns, totals.walks
    );
    println!(
        "aprocs parked {} | records read back from disk {} | messages that waited for a read {}",
        totals.parks, totals.cold_reads, totals.arrivals_held
    );
    for (oracle, worlds) in &totals.by_oracle {
        println!("  {oracle} red in {worlds} worlds");
    }
    if args.twice {
        println!("traces that differ between two runs of a seed: {}", totals.traces_differ);
    }
    for failure in &totals.first_failures {
        println!("  {failure}");
    }
    let found = totals.red > 0 || totals.traces_differ > 0;
    // A clean build must find nothing. A planted bug must be found.
    if found == args.canary.is_some() { ExitCode::SUCCESS } else { ExitCode::from(1) }
}
