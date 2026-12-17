//! Read side of the hybrid sorted map: a sorted ring while small, a tree when large.
use std::collections::{btree_map, vec_deque, BTreeMap, VecDeque};
use std::ops::Bound::{Excluded, Included, Unbounded};
use std::ops::RangeBounds;

pub enum L1Map<K, V> {
    Ring(VecDeque<(K, V)>),
    Tree(BTreeMap<K, V>),
}

pub enum Iter<'a, K, V> {
    Ring(vec_deque::Iter<'a, (K, V)>),
    Tree(btree_map::Iter<'a, K, V>),
}

impl<K, V> Clone for Iter<'_, K, V> {
    fn clone(&self) -> Self {
        match self {
            Self::Ring(rows) => Self::Ring(rows.clone()),
            Self::Tree(rows) => Self::Tree(rows.clone()),
        }
    }
}

impl<'a, K, V> Iterator for Iter<'a, K, V> {
    type Item = (&'a K, &'a V);

    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        match self {
            Self::Ring(rows) => rows.next().map(|(key, value)| (key, value)),
            Self::Tree(rows) => rows.next(),
        }
    }
}

pub enum Range<'a, K, V> {
    Empty,
    Ring(vec_deque::Iter<'a, (K, V)>),
    Tree(btree_map::Range<'a, K, V>),
}

impl<'a, K, V> Iterator for Range<'a, K, V> {
    type Item = (&'a K, &'a V);

    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        match self {
            Self::Empty => None,
            Self::Ring(rows) => rows.next().map(|(key, value)| (key, value)),
            Self::Tree(rows) => rows.next(),
        }
    }
}

impl<K, V> DoubleEndedIterator for Range<'_, K, V> {
    #[inline]
    fn next_back(&mut self) -> Option<Self::Item> {
        match self {
            Self::Empty => None,
            Self::Ring(rows) => rows.next_back().map(|(key, value)| (key, value)),
            Self::Tree(rows) => rows.next_back(),
        }
    }
}

impl<K: Ord, V> L1Map<K, V> {
    pub fn iter(&self) -> Iter<'_, K, V> {
        match self {
            Self::Ring(rows) => Iter::Ring(rows.iter()),
            Self::Tree(rows) => Iter::Tree(rows.iter()),
        }
    }

    /// Unlike `BTreeMap::range`, inverted bounds select nothing.
    #[inline]
    pub fn range<R: RangeBounds<K>>(&self, bounds: R) -> Range<'_, K, V> {
        match (bounds.start_bound(), bounds.end_bound()) {
            (Excluded(i), Excluded(j)) if i >= j => return Range::Empty,
            (Included(i) | Excluded(i), Included(j)) if i > j => return Range::Empty,
            (Included(i), Excluded(j)) if i > j => return Range::Empty,
            _ => (),
        }
        match self {
            Self::Tree(rows) => Range::Tree(rows.range(bounds)),
            Self::Ring(rows) => {
                let start = match bounds.start_bound() {
                    Included(i) => rows.partition_point(|(k, _)| k < i),
                    Excluded(i) => rows.partition_point(|(k, _)| k <= i),
                    Unbounded => 0,
                };
                let end = match bounds.end_bound() {
                    Included(i) => rows.partition_point(|(k, _)| k <= i),
                    Excluded(i) => rows.partition_point(|(k, _)| k < i),
                    Unbounded => rows.len(),
                };
                if start > end {
                    Range::Empty
                } else {
                    Range::Ring(rows.range(start..end))
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn maps() -> [L1Map<u64, u64>; 2] {
        let mut ring: VecDeque<_> = (0..4).map(|k| (10 * k, k)).collect();
        ring.drain(..3);
        ring.extend((4..7).map(|k| (10 * k, k)));
        [
            L1Map::Tree(ring.iter().copied().collect()),
            L1Map::Ring(ring),
        ]
    }

    #[test]
    fn both_representations_select_the_same_rows() {
        let keys = [0, 29, 30, 31, 45, 60, 61];
        let ends = |k| [Included(k), Excluded(k), Unbounded];
        let [tree, ring] = maps();
        for bounds in keys.iter().flat_map(|&a| keys.iter().map(move |&b| (a, b))) {
            for lower in ends(bounds.0) {
                for upper in ends(bounds.1) {
                    let want: Vec<_> = ring
                        .iter()
                        .filter(|(k, _)| (lower, upper).contains(*k))
                        .collect();
                    for map in [&tree, &ring] {
                        assert_eq!(map.range((lower, upper)).collect::<Vec<_>>(), want);
                        let last = map.range((lower, upper)).next_back();
                        assert_eq!(last, want.last().copied());
                    }
                }
            }
        }
    }

    #[test]
    fn inverted_bounds_are_empty_not_a_panic() {
        for map in maps() {
            assert!(map.range((Included(50), Included(40))).next().is_none());
            assert!(map.range((Excluded(40), Excluded(40))).next().is_none());
        }
    }
}
