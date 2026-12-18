//! Two-lane daily volume history read by node #115 at 0x3674670.
//! Storage promotion and calendar encoding are outside this read-only projection.

use std::collections::{BTreeMap, VecDeque};

pub type Lanes = (u64, u64);

/// Ring rows must have strictly increasing keys in logical deque order.
pub enum DailyVolumes<K> {
    Ring(VecDeque<(K, Lanes)>),
    Tree(BTreeMap<K, Lanes>),
}

impl<K: Ord> DailyVolumes<K> {
    #[inline]
    pub fn get(&self, key: &K) -> Option<&Lanes> {
        match self {
            Self::Tree(rows) => rows.get(key),
            Self::Ring(rows) => rows
                .binary_search_by(|row| row.0.cmp(key))
                .ok()
                .and_then(|i| rows.get(i))
                .map(|row| &row.1),
        }
    }

    /// Pass the calendar subtraction for a positive day offset and the
    /// reporting, saturating addition used by the quantity implementation.
    #[inline]
    pub fn previous_days(
        &self,
        days: u32,
        mut day_before: impl FnMut(u32) -> K,
        mut add: impl FnMut(u64, u64) -> u64,
    ) -> Lanes {
        let mut sum = (0, 0);
        for back in 1..=days {
            let key = day_before(back);
            if let Some(row) = self.get(&key) {
                sum.0 = add(sum.0, row.0);
                sum.1 = add(sum.1, row.1);
            }
        }
        sum
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wrapped_ring_and_tree_use_the_same_dates_and_lane_order() {
        let mut ring = VecDeque::with_capacity(4);
        ring.extend([(0, (0, 0)), (85, (1, 1)), (86, (7, 3)), (99, (u64::MAX, 2))]);
        ring.pop_front();
        ring.push_back((100, (42, 42)));
        assert!(!ring.as_slices().1.is_empty());
        let tree = ring.iter().copied().collect();
        for rows in [DailyVolumes::Tree(tree), DailyVolumes::Ring(ring)] {
            let mut terms = vec![];
            let sum = rows.previous_days(
                14,
                |n| 100 - n,
                |a, b| {
                    terms.push((a, b));
                    a.saturating_add(b)
                },
            );
            assert_eq!(terms, [(0, u64::MAX), (0, 2), (u64::MAX, 7), (2, 3)]);
            assert_eq!(sum, (u64::MAX, 5));
            assert_eq!(rows.get(&98), None);
            assert_eq!(rows.get(&101), None);
        }
    }

    #[test]
    fn empty_storage_still_subtracts_dates() {
        for rows in [
            DailyVolumes::Tree(BTreeMap::new()),
            DailyVolumes::Ring(VecDeque::new()),
        ] {
            let mut dates = vec![];
            for n in [0, 3] {
                assert_eq!(
                    rows.previous_days(
                        n,
                        |k| {
                            dates.push(k);
                            k
                        },
                        |_, _| unreachable!()
                    ),
                    (0, 0)
                );
            }
            assert_eq!(dates, [1, 2, 3]);
        }
    }
}
