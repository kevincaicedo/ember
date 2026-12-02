//! Ember's kernel: aprocs run as slices inside an InfinityDB cell loop.
//!
//! The kernel is a [`CellPlane`](inf_runtime::CellPlane). InfinityDB's `CellLoop` drives it,
//! one bounded iteration at a time, and Ember adds no loop step of its own (ADR-0001 D1).
//!
//! - [`kernel`]: the kernel core, without I/O: the aproc table, the mailbox, the eight-state
//!   slice machine, timers, spawn and exit, budgets, and recovery from the log.
//! - [`cell`]: [`cell::KernelPlane`], which runs the kernel on a cell loop.
//! - [`devlog`]: a stand-in for InfinityDB's cell log, until its durable-cell crate exists.
//! - [`sched`] and [`wheel`]: the weighted picker and the timer wheel.
//! - [`EmberPlane`]: the toy plane of the M0.1 seam spike, kept as the proof of the step
//!   mapping.

pub mod cell;
pub mod devlog;
pub mod kernel;
pub mod park;
mod plane;
pub mod sched;
pub mod wheel;

#[cfg(feature = "canary")]
pub use plane::Canary;
pub use plane::{
    Ack, EmberPlane, Message, PlaneConfig, PlaneStats, SPIKE_RECORD_BYTES, SliceRun, SpikeRecord,
    TornTail, decode_spike_records,
};
