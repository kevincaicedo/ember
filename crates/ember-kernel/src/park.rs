//! Where parked aprocs are kept (ADR-0003 D6, milestone M0.4).
//!
//! An aproc that nothing is waiting to run is **parked**: the kernel writes its record to a
//! [`ParkStore`] and drops its own copy. What stays in memory is the entry that finds the
//! record again. A message, a timer, a signal or a tool result brings the aproc back. When
//! the record is still in memory that is immediate. When the store has moved it to disk,
//! the kernel asks its host for a read and holds what arrives until the bytes are back.
//!
//! The log stays the authority. A parked record is a projection of it: after a crash the
//! kernel rebuilds every aproc from the log and the store starts empty.

use std::collections::BTreeMap;

use ember_types::Apid;

/// What a store returns for a parked record.
#[derive(Debug, PartialEq, Eq)]
pub enum Taken {
    /// The record was in memory. The store no longer holds it.
    Ram(Vec<u8>),
    /// The record is on disk. The kernel releases
    /// [`Outbound::ColdRead`](crate::kernel::Outbound::ColdRead), and its host reads the
    /// bytes and calls [`Kernel::hydrated`](crate::kernel::Kernel::hydrated).
    Cold,
    /// The store has no such record. The kernel stops: a parked aproc was lost.
    Missing,
}

/// A place for the records of parked aprocs.
pub trait ParkStore: std::fmt::Debug {
    /// Stores the record of an aproc that was just parked.
    fn put(&mut self, apid: Apid, record: Vec<u8>);

    /// Gives a record back, or says that it must be read from disk.
    fn take(&mut self, apid: Apid) -> Taken;

    /// Reads a record without taking it, wherever it is. For checks and inspection, never
    /// on the path of a request.
    fn peek(&self, apid: Apid) -> Option<Vec<u8>>;
}

/// A store that keeps every record in memory.
///
/// It stands in for `inf-store`'s tiered table, which holds the records as opaque values and
/// moves cold ones to disk.
#[derive(Debug, Default)]
pub struct RamPark {
    records: BTreeMap<Apid, Box<[u8]>>,
}

impl RamPark {
    /// How many records it holds.
    #[must_use]
    pub fn len(&self) -> usize {
        self.records.len()
    }

    /// Whether it holds none.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.records.is_empty()
    }
}

impl ParkStore for RamPark {
    fn put(&mut self, apid: Apid, record: Vec<u8>) {
        self.records.insert(apid, record.into_boxed_slice());
    }

    fn take(&mut self, apid: Apid) -> Taken {
        match self.records.remove(&apid) {
            Some(record) => Taken::Ram(record.into_vec()),
            None => Taken::Missing,
        }
    }

    fn peek(&self, apid: Apid) -> Option<Vec<u8>> {
        self.records.get(&apid).map(|record| record.to_vec())
    }
}
