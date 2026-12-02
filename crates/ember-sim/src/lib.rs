//! Ember's deterministic simulator.
//!
//! Everything here is driven by a seed. There is no thread, no wall clock and no ambient
//! randomness, so a failing seed replays exactly.
//!
//! - [`run_world`]: a whole kernel on InfinityDB's loop and simulated disk, with clients, a
//!   fake model provider, fake tools, power cuts and restarts, and the M0 oracles (O1, O4,
//!   O6, O7, O10, O13), each with a planted bug that turns it red. O7 uses a second reader
//!   of the log that shares no code with the kernel.
//! - `examples/campaign.rs`: many worlds on every core, for the seed volumes of the gates.
//! - [`run_spike`]: the M0.1 seam spike, kept as the proof of the step mapping.
//!
//! One cell and one shard so far. The fleet, the network and the remaining oracles come
//! with their milestones (ADR-0014).

mod driver;
mod rng;
mod spike;
mod walker;
mod world;

pub use driver::SimDriver;
pub use rng::Rng;
pub use spike::{SpikeOptions, SpikeReport, run_spike};
pub use world::{WorldOptions, WorldReport, run_world};
