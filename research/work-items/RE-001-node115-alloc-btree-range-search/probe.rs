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

impl<K: Ord, V> L1Map<K, V> {
    pub fn range<R: std::ops::RangeBounds<K>>(&self, range: R) -> Range<'_, K, V> {
        let empty = match (range.start_bound(), range.end_bound()) {
            (Bound::Excluded(s), Bound::Excluded(e)) => s >= e,
            (Bound::Included(s), Bound::Included(e))
            | (Bound::Included(s), Bound::Excluded(e))
            | (Bound::Excluded(s), Bound::Included(e)) => s > e,
            _ => false,
        };
        if empty {
            return Range::Empty;
        }
        match self {
            Self::Small(rows) => {
                let start = match range.start_bound() {
                    Bound::Included(k) => rows.partition_point(|(r, _)| r < k),
                    Bound::Excluded(k) => rows.partition_point(|(r, _)| r <= k),
                    Bound::Unbounded => 0,
                };
                let end = match range.end_bound() {
                    Bound::Included(k) => rows.partition_point(|(r, _)| r <= k),
                    Bound::Excluded(k) => rows.partition_point(|(r, _)| r < k),
                    Bound::Unbounded => rows.len(),
                };
                if end < start {
                    return Range::Empty;
                }
                Range::Small(rows.range(start..end))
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
#[derive(PartialEq, Eq, PartialOrd, Ord)]
pub struct Priority(std::cmp::Reverse<u32>, u64);
type Key = [u8; 20];
type Value = [u64; 7];
#[unsafe(no_mangle)]
pub fn priority(
    m: &L1Map<Priority, usize>,
    r: (Bound<Priority>, Bound<Priority>),
) -> Range<'_, Priority, usize> {
    m.range(r)
}
#[unsafe(no_mangle)]
pub fn address(m: &L1Map<Key, Value>, r: (Bound<Key>, Bound<Key>)) -> Range<'_, Key, Value> {
    m.range(r)
}
#[unsafe(no_mangle)]
pub fn prefix(m: &L1Map<Key, Value>, r: std::ops::RangeToInclusive<Key>) -> Range<'_, Key, Value> {
    m.range(r)
}
