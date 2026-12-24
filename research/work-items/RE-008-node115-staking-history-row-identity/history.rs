// SPDX-License-Identifier: MIT
// 0x3be6f50: the newest stake-history row at or before a round.
use std::collections::BTreeMap;

pub mod l1_map {
    use std::collections::{BTreeMap, VecDeque, btree_map, vec_deque};

    pub enum L1Map<K, V> {
        Small(VecDeque<(K, V)>),
        Large(BTreeMap<K, V>),
    }

    pub enum Range<'a, K, V> {
        Small(vec_deque::Iter<'a, (K, V)>),
        Large(btree_map::Range<'a, K, V>),
    }

    impl<'a, K, V> Iterator for Range<'a, K, V> {
        type Item = (&'a K, &'a V);
        fn next(&mut self) -> Option<Self::Item> {
            match self {
                Self::Small(rows) => rows.next().map(|(k, v)| (k, v)),
                Self::Large(rows) => rows.next(),
            }
        }
    }

    impl<'a, K, V> DoubleEndedIterator for Range<'a, K, V> {
        fn next_back(&mut self) -> Option<Self::Item> {
            match self {
                Self::Small(rows) => rows.next_back().map(|(k, v)| (k, v)),
                Self::Large(rows) => rows.next_back(),
            }
        }
    }

    impl<K: Ord + Copy, V> L1Map<K, V> {
        #[inline]
        pub fn up_to(&self, last: K) -> Range<'_, K, V> {
            match self {
                Self::Small(rows) => {
                    let end = rows.partition_point(|row| row.0 <= last);
                    Range::Small(rows.range(..end))
                }
                Self::Large(rows) => Range::Large(rows.range(..=last)),
            }
        }
    }
}

pub mod round {
    #[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
    pub struct Round(pub u64);

    impl std::ops::Add<u64> for Round {
        type Output = Round;
        fn add(self, n: u64) -> Round {
            let (sum, overflow) = self.0.overflowing_add(n);
            if overflow {
                Round(self.0.saturating_add(n))
            } else {
                Round(sum)
            }
        }
    }
}

pub struct StakeHistory {
    rows: l1_map::L1Map<u64, [u64; 9]>,
    anchor: u64,
}

impl StakeHistory {
    #[inline]
    fn cutoff(&self, now: u64) -> u64 {
        let anchor = round::Round(self.anchor);
        if round::Round(now) < anchor + 2000 {
            anchor.0
        } else {
            (now - 200).max(anchor.0)
        }
    }
}

#[unsafe(no_mangle)]
pub fn history_row(history: &StakeHistory, now: u64) -> Option<(&u64, &[u64; 9])> {
    history.rows.up_to(history.cutoff(now)).next_back()
}

/// Not a node claim: a second user, so the tree's range search stays a shared function.
#[unsafe(no_mangle)]
pub fn count_up_to(rows: &BTreeMap<u64, [u64; 9]>, last: u64) -> usize {
    rows.range(..=last).count()
}
