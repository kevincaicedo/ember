//! Ember's timer wheel (ADR-0001 D8).
//!
//! Sleeps and deadlines live here, not in InfinityDB's loop timers. The cell arms one loop
//! timer at the wheel's earliest deadline; when it fires, the kernel drains what is due.
//! The entries are part of the aproc state, so the wheel is rebuilt from the log at
//! recovery. A firing is logged as a message whose id is the timer's id, so it is consumed
//! once like any other message (ADR-0003 D8).

use std::collections::{BTreeMap, BTreeSet};

use ember_types::Apid;
use inf_foundation::time::Nanos;

/// One armed timer.
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct TimerEntry {
    /// When the timer is due.
    pub deadline: Nanos,
    /// The aproc that set it.
    pub apid: Apid,
    /// The timer's id, unique within its aproc.
    pub timer: u64,
}

/// See the module documentation.
#[derive(Debug, Default)]
pub struct TimerWheel {
    by_deadline: BTreeSet<TimerEntry>,
    by_owner: BTreeMap<(Apid, u64), Nanos>,
}

impl TimerWheel {
    /// An empty wheel.
    #[must_use]
    pub fn new() -> TimerWheel {
        TimerWheel::default()
    }

    /// Arms a timer. Setting a timer that is already armed moves it.
    pub fn set(&mut self, apid: Apid, timer: u64, deadline: Nanos) {
        if let Some(old) = self.by_owner.insert((apid, timer), deadline) {
            self.by_deadline.remove(&TimerEntry { deadline: old, apid, timer });
        }
        self.by_deadline.insert(TimerEntry { deadline, apid, timer });
    }

    /// Disarms a timer. Returns whether it was armed.
    pub fn cancel(&mut self, apid: Apid, timer: u64) -> bool {
        match self.by_owner.remove(&(apid, timer)) {
            Some(deadline) => self.by_deadline.remove(&TimerEntry { deadline, apid, timer }),
            None => false,
        }
    }

    /// The earliest deadline: where the cell's loop timer belongs.
    #[must_use]
    pub fn next_deadline(&self) -> Option<Nanos> {
        self.by_deadline.first().map(|entry| entry.deadline)
    }

    /// The number of armed timers.
    #[must_use]
    pub fn len(&self) -> usize {
        self.by_deadline.len()
    }

    /// Whether no timer is armed.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.by_deadline.is_empty()
    }

    /// Takes up to `max` timers that are due at `now`, earliest first. Timers with the same
    /// deadline leave in apid order, then timer order, so a replay drains them identically.
    pub fn drain_due(&mut self, now: Nanos, max: usize) -> Vec<TimerEntry> {
        let mut due = Vec::new();
        while due.len() < max {
            let Some(&entry) = self.by_deadline.first() else { break };
            if entry.deadline > now {
                break;
            }
            self.by_deadline.pop_first();
            self.by_owner.remove(&(entry.apid, entry.timer));
            due.push(entry);
        }
        due
    }

    /// Every armed timer, in the order it will fire: what a checkpoint stores.
    pub fn entries(&self) -> impl Iterator<Item = &TimerEntry> {
        self.by_deadline.iter()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn apid(counter: u64) -> Apid {
        Apid::new(0, 0, 1, counter).expect("in range")
    }

    #[test]
    fn timers_fire_in_deadline_order_and_only_when_due() {
        let mut wheel = TimerWheel::new();
        wheel.set(apid(1), 1, Nanos::from_millis(30));
        wheel.set(apid(2), 1, Nanos::from_millis(10));
        wheel.set(apid(1), 2, Nanos::from_millis(20));
        assert_eq!(wheel.next_deadline(), Some(Nanos::from_millis(10)));
        assert!(wheel.drain_due(Nanos::from_millis(9), 10).is_empty());
        let due = wheel.drain_due(Nanos::from_millis(20), 10);
        assert_eq!(
            due.iter().map(|e| (e.apid.counter(), e.timer)).collect::<Vec<_>>(),
            [(2, 1), (1, 2)]
        );
        assert_eq!(wheel.next_deadline(), Some(Nanos::from_millis(30)));
        assert_eq!(wheel.len(), 1);
    }

    #[test]
    fn a_drain_is_bounded_and_resumes() {
        let mut wheel = TimerWheel::new();
        for counter in 0..10 {
            wheel.set(apid(counter), 1, Nanos::from_millis(5));
        }
        assert_eq!(wheel.drain_due(Nanos::from_millis(5), 4).len(), 4);
        assert_eq!(wheel.drain_due(Nanos::from_millis(5), 100).len(), 6);
        assert!(wheel.is_empty());
        assert_eq!(wheel.next_deadline(), None);
    }

    #[test]
    fn setting_again_moves_a_timer_and_cancel_removes_it() {
        let mut wheel = TimerWheel::new();
        wheel.set(apid(1), 7, Nanos::from_millis(10));
        wheel.set(apid(1), 7, Nanos::from_millis(50));
        assert_eq!(wheel.len(), 1);
        assert_eq!(wheel.next_deadline(), Some(Nanos::from_millis(50)));
        assert!(wheel.cancel(apid(1), 7));
        assert!(!wheel.cancel(apid(1), 7));
        assert!(wheel.is_empty());
    }

    #[test]
    fn entries_list_what_a_checkpoint_stores() {
        let mut wheel = TimerWheel::new();
        wheel.set(apid(2), 1, Nanos::from_millis(2));
        wheel.set(apid(1), 1, Nanos::from_millis(1));
        let mut rebuilt = TimerWheel::new();
        for entry in wheel.entries() {
            rebuilt.set(entry.apid, entry.timer, entry.deadline);
        }
        assert_eq!(rebuilt.entries().collect::<Vec<_>>(), wheel.entries().collect::<Vec<_>>());
    }
}
