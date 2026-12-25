//! Quantity adapter at 0x3ebfdb0. Indices are half-open, search bounds inclusive.
use crate::{Direction, prune_range};
use std::ops::Range;
use std::sync::atomic::{AtomicU64, Ordering};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SearchRange {
    pub indices: Range<u64>,
    pub low: u64,
    pub high: u64,
    pub direction: Direction,
    pub budget: u64,
    pub minimum: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Partition {
    Pruned,
    Serial,
    Split {
        left: SearchRange,
        right: SearchRange,
    },
}

impl SearchRange {
    /// One adapter decision for an ordered capture with positive minimum.
    /// Supply the registry capacity only for a migrated job. The native
    /// caller carries the index count separately, assumed consistent here.
    pub fn partition(&self, shared: &AtomicU64, migrated_capacity: Option<u64>) -> Partition {
        if prune_range(
            shared.load(Ordering::SeqCst),
            self.low,
            self.high,
            self.direction,
        ) {
            return Partition::Pruned;
        }
        let half = (self.indices.end - self.indices.start) / 2;
        if half < self.minimum {
            return Partition::Serial;
        }
        let budget = match migrated_capacity {
            Some(capacity) => capacity.max(self.budget / 2),
            None if self.budget == 0 => return Partition::Serial,
            None => self.budget / 2,
        };
        let cut = self.indices.start + half;
        let pivot = self.low + (self.high - self.low) / 2;
        Partition::Split {
            left: Self {
                indices: self.indices.start..cut,
                high: pivot,
                budget,
                ..self.clone()
            },
            right: Self {
                indices: cut..self.indices.end,
                low: pivot,
                budget,
                ..self.clone()
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{publish, select};

    fn range(direction: Direction) -> SearchRange {
        SearchRange {
            indices: 17..24,
            low: u64::MAX - 9,
            high: u64::MAX,
            direction,
            budget: 5,
            minimum: 3,
        }
    }

    #[test]
    fn odd_span_and_shared_midpoint() {
        for d in [Direction::First, Direction::Last] {
            let job = range(d);
            let shared = AtomicU64::new(u64::MAX - 5);
            let Partition::Split { left, right } = job.partition(&shared, None) else {
                panic!()
            };
            assert_eq!(
                left,
                SearchRange {
                    indices: 17..20,
                    high: u64::MAX - 5,
                    budget: 2,
                    ..job.clone()
                }
            );
            assert_eq!(
                right,
                SearchRange {
                    indices: 20..24,
                    low: u64::MAX - 5,
                    budget: 2,
                    ..job
                }
            );
            assert_eq!(left.partition(&shared, None), Partition::Serial);
            assert_eq!(right.partition(&shared, None), Partition::Serial);
            assert!(publish(&shared, left.high, d));
            assert!(publish(&shared, right.low, d));
            let first = d == Direction::First;
            assert_eq!(
                select(Some(17), Some(23), d),
                Some(if first { 17 } else { 23 })
            );
            assert!(publish(
                &shared,
                if first { left.high - 1 } else { right.low + 1 },
                d
            ));
            assert_eq!(
                if first { right } else { left }.partition(&shared, Some(8)),
                Partition::Pruned
            );
        }
    }

    #[test]
    fn migration_and_threshold() {
        let mut job = range(Direction::First);
        let shared = AtomicU64::new(job.low);
        job.high = job.low;
        for (budget, capacity, expected) in [
            (0, Some(6), 6),
            (1, None, 0),
            (9, Some(2), 4),
            (9, Some(8), 8),
        ] {
            job.budget = budget;
            let Partition::Split { left, right } = job.partition(&shared, capacity) else {
                panic!()
            };
            assert_eq!((left.budget, right.budget), (expected, expected));
            assert_eq!((left.high, right.low), (job.low, job.low));
        }
        job.budget = 0;
        assert_eq!(job.partition(&shared, None), Partition::Serial);
        job.indices.end = 22;
        assert_eq!(job.partition(&shared, Some(6)), Partition::Serial);
    }
}
