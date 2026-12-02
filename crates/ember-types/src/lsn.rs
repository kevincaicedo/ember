//! Log sequence numbers.

use core::fmt;

/// The position of one record in a cell's log. Larger means later.
///
/// `Lsn::ZERO` is the position before the first record: a log whose durable watermark is
/// `Lsn::ZERO` holds nothing durable.
#[derive(Copy, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct Lsn(u64);

impl Lsn {
    /// The position before the first record.
    pub const ZERO: Lsn = Lsn(0);

    /// The LSN with this raw value.
    #[must_use]
    pub const fn new(raw: u64) -> Lsn {
        Lsn(raw)
    }

    /// The raw value.
    #[must_use]
    pub const fn get(self) -> u64 {
        self.0
    }

    /// The next position, or `None` when the counter is exhausted.
    #[must_use]
    pub const fn next(self) -> Option<Lsn> {
        match self.0.checked_add(1) {
            Some(raw) => Some(Lsn(raw)),
            None => None,
        }
    }
}

impl fmt::Debug for Lsn {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Lsn({})", self.0)
    }
}

impl fmt::Display for Lsn {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

#[cfg(test)]
mod tests {
    use super::Lsn;

    #[test]
    fn next_counts_up_and_stops_at_the_end() {
        assert_eq!(Lsn::ZERO.next(), Some(Lsn::new(1)));
        assert!(Lsn::new(7) < Lsn::new(8));
        assert_eq!(Lsn::new(u64::MAX).next(), None);
    }
}
