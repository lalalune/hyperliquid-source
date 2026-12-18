// MIT. Range implementation from RE-006-node115-priority-range/crate/mymap.rs.
// This probe specializes both two-bound lookups and an inclusive upper bound.
#![allow(dead_code)]
use std::collections::{BTreeMap, VecDeque, btree_map, vec_deque};
use std::ops::Bound;
pub enum L1Map<K, V> {
    Small(VecDeque<(K, V)>),
    Large(BTreeMap<K, V>),
}
pub enum Range<'a, K, V> {
    Empty,
    Small(vec_deque::Iter<'a, (K, V)>),
    Large(btree_map::Range<'a, K, V>),
}

// Bound checks and slice selection from MIT RE-006-priority-range-2dbd590/range.rs.
impl<K: Ord, V> L1Map<K, V> {
    pub fn range<R: std::ops::RangeBounds<K>>(&self, range: R) -> Range<'_, K, V> {
        use Bound::*;
        let empty = match (range.start_bound(), range.end_bound()) {
            (Excluded(s), Excluded(e)) => s >= e,
            (s, Included(e)) => {
                if matches!(s, Unbounded) {
                    false
                } else {
                    match s {
                        Included(s) | Excluded(s) => s > e,
                        Unbounded => unreachable!(),
                    }
                }
            }
            (Included(s), Excluded(e)) => s > e,
            _ => false,
        };
        if empty {
            return Range::Empty;
        }
        match self {
            Self::Small(rows) => {
                let start = match range.start_bound() {
                    Included(k) => rows.partition_point(|(r, _)| r < k),
                    Excluded(k) => rows.partition_point(|(r, _)| r <= k),
                    Unbounded => 0,
                };
                let end = match range.end_bound() {
                    Included(k) => rows.partition_point(|(r, _)| r <= k),
                    Excluded(k) => rows.partition_point(|(r, _)| r < k),
                    Unbounded => rows.len(),
                };
                (start <= end)
                    .then(|| rows.range(start..end))
                    .map(Range::Small)
                    .unwrap_or(Range::Empty)
            }
            Self::Large(tree) => Range::Large(tree.range(range)),
        }
    }
}
impl<'a, K, V> Iterator for Range<'a, K, V> {
    type Item = (&'a K, &'a V);

    fn next(&mut self) -> Option<Self::Item> {
        match self {
            Self::Empty => None,
            Self::Small(rows) => rows.next().map(|(k, v)| (k, v)),
            Self::Large(range) => range.next(),
        }
    }
}
