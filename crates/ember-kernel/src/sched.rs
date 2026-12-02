//! The scheduler skeleton: three classes and a weighted picker (M0.3).
//!
//! Real-time, interactive and background aprocs wait in their own queues. The picker
//! shares slices between the classes that have work in proportion to their weights, so a
//! busy class slows the others and never starves them. Token leases and mClock arrive in
//! M1 (ADR-0006).

use std::collections::{BTreeSet, VecDeque};

use ember_types::Apid;

pub use ember_types::SchedClass;

/// How many slices each class gets when all three have work: 8 real-time, 4 interactive,
/// 1 background.
pub const DEFAULT_WEIGHTS: [u32; 3] = [8, 4, 1];

/// Runnable aprocs, by class.
#[derive(Debug)]
pub struct Scheduler {
    queues: [VecDeque<Apid>; 3],
    weights: [u32; 3],
    /// Smooth weighted round-robin state: a class's credit grows by its weight on every
    /// pick it competes in, and the winner pays the sum of the competing weights.
    credit: [i64; 3],
    queued: BTreeSet<Apid>,
}

impl Default for Scheduler {
    fn default() -> Scheduler {
        Scheduler::new(DEFAULT_WEIGHTS)
    }
}

impl Scheduler {
    /// A scheduler with these weights. A weight of zero is raised to one, so every class
    /// with work is served.
    #[must_use]
    pub fn new(weights: [u32; 3]) -> Scheduler {
        Scheduler {
            queues: [VecDeque::new(), VecDeque::new(), VecDeque::new()],
            weights: weights.map(|weight| weight.max(1)),
            credit: [0; 3],
            queued: BTreeSet::new(),
        }
    }

    /// Makes `apid` runnable in `class`. An aproc that is already queued stays where it is,
    /// and the call returns false.
    pub fn push(&mut self, class: SchedClass, apid: Apid) -> bool {
        if !self.queued.insert(apid) {
            return false;
        }
        self.queues[class as usize].push_back(apid);
        true
    }

    /// Whether `apid` waits in a queue.
    #[must_use]
    pub fn contains(&self, apid: Apid) -> bool {
        self.queued.contains(&apid)
    }

    /// The number of queued aprocs.
    #[must_use]
    pub fn len(&self) -> usize {
        self.queued.len()
    }

    /// Whether no aproc is queued.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.queued.is_empty()
    }

    /// The next aproc to run, with its class. Inside a class the order is first in, first
    /// out.
    pub fn pick(&mut self) -> Option<(SchedClass, Apid)> {
        let mut total: i64 = 0;
        let mut best: Option<usize> = None;
        for class in 0..3 {
            if self.queues[class].is_empty() {
                continue;
            }
            self.credit[class] += i64::from(self.weights[class]);
            total += i64::from(self.weights[class]);
            // A tie goes to the higher-priority class, which is the lower index.
            if best.is_none_or(|current| self.credit[class] > self.credit[current]) {
                best = Some(class);
            }
        }
        let class = best?;
        self.credit[class] -= total;
        let apid = self.queues[class].pop_front()?;
        self.queued.remove(&apid);
        Some((SchedClass::ALL[class], apid))
    }

    /// Takes `apid` out of its queue, for an aproc that was held or that exited.
    pub fn remove(&mut self, apid: Apid) -> bool {
        if !self.queued.remove(&apid) {
            return false;
        }
        for queue in &mut self.queues {
            queue.retain(|queued| *queued != apid);
        }
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn apid(counter: u64) -> Apid {
        Apid::new(0, 0, 1, counter).expect("in range")
    }

    #[test]
    fn one_class_alone_is_first_in_first_out() {
        let mut sched = Scheduler::default();
        for counter in 0..5 {
            assert!(sched.push(SchedClass::Int, apid(counter)));
        }
        assert!(!sched.push(SchedClass::Int, apid(0)), "already queued");
        let order: Vec<u64> =
            std::iter::from_fn(|| sched.pick()).map(|(_, apid)| apid.counter()).collect();
        assert_eq!(order, [0, 1, 2, 3, 4]);
        assert!(sched.is_empty());
        assert_eq!(sched.pick(), None);
    }

    #[test]
    fn busy_classes_share_by_weight_and_none_starves() {
        let mut sched = Scheduler::default();
        let mut next = 0u64;
        let mut picks = [0u32; 3];
        // Keep every class full and count who is picked.
        for _ in 0..1_300 {
            for &class in SchedClass::ALL {
                while sched.queues[class as usize].len() < 4 {
                    sched.push(class, apid(next));
                    next += 1;
                }
            }
            let (class, _) = sched.pick().expect("all classes have work");
            picks[class as usize] += 1;
        }
        // 8 : 4 : 1 of 1,300 picks.
        assert_eq!(picks, [800, 400, 100]);
    }

    #[test]
    fn an_idle_class_gives_its_share_away() {
        let mut sched = Scheduler::default();
        let mut next = 0u64;
        let mut picks = [0u32; 3];
        for _ in 0..500 {
            for class in [SchedClass::Int, SchedClass::Bg] {
                while sched.queues[class as usize].len() < 4 {
                    sched.push(class, apid(next));
                    next += 1;
                }
            }
            let (class, _) = sched.pick().expect("two classes have work");
            picks[class as usize] += 1;
        }
        assert_eq!(picks, [0, 400, 100]);
    }

    #[test]
    fn a_removed_aproc_is_not_picked() {
        let mut sched = Scheduler::default();
        sched.push(SchedClass::Bg, apid(1));
        sched.push(SchedClass::Bg, apid(2));
        assert!(sched.contains(apid(1)));
        assert!(sched.remove(apid(1)));
        assert!(!sched.remove(apid(1)));
        assert_eq!(sched.len(), 1);
        assert_eq!(sched.pick(), Some((SchedClass::Bg, apid(2))));
    }
}
