#![forbid(unsafe_code)]
#![allow(dead_code)]

use std::collections::{btree_map, BTreeMap, VecDeque};

pub enum L1Map<K, V> {
    Small(VecDeque<(K, V)>),
    Large(BTreeMap<K, V>),
}

pub enum Iter<'a, K, V> {
    Small(std::collections::vec_deque::Iter<'a, (K, V)>),
    Large(btree_map::Iter<'a, K, V>),
}

impl<'a, K, V> Iterator for Iter<'a, K, V> {
    type Item = (&'a K, &'a V);

    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        match self {
            Self::Small(rows) => rows.next().map(|(k, v)| (k, v)),
            Self::Large(rows) => rows.next(),
        }
    }

    #[inline]
    fn size_hint(&self) -> (usize, Option<usize>) {
        match self {
            Self::Small(rows) => rows.size_hint(),
            Self::Large(rows) => rows.size_hint(),
        }
    }
}

pub enum IntoIter<K, V> {
    Small(std::collections::vec_deque::IntoIter<(K, V)>),
    Large(btree_map::IntoIter<K, V>),
}

impl<K, V> Iterator for IntoIter<K, V> {
    type Item = (K, V);

    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        match self {
            Self::Small(it) => it.next(),
            Self::Large(it) => it.next(),
        }
    }

    #[inline]
    fn size_hint(&self) -> (usize, Option<usize>) {
        match self {
            Self::Small(it) => it.size_hint(),
            Self::Large(it) => it.size_hint(),
        }
    }
}

impl<K, V> IntoIterator for L1Map<K, V> {
    type Item = (K, V);
    type IntoIter = IntoIter<K, V>;

    #[inline]
    fn into_iter(self) -> Self::IntoIter {
        match self {
            Self::Small(dq) => IntoIter::Small(dq.into_iter()),
            Self::Large(bt) => IntoIter::Large(bt.into_iter()),
        }
    }
}

impl<K, V> L1Map<K, V> {
    #[inline]
    pub fn len(&self) -> usize {
        match self {
            Self::Small(dq) => dq.len(),
            Self::Large(bt) => bt.len(),
        }
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn get(&self, key: &K) -> Option<&V>
    where
        K: Ord,
    {
        match self {
            Self::Small(deque) => deque
                .binary_search_by(|(k, _)| k.cmp(key))
                .ok()
                .and_then(|idx| deque.get(idx).map(|(_, v)| v)),
            Self::Large(map) => map.get(key),
        }
    }

    pub fn iter(&self) -> Iter<'_, K, V> {
        match self {
            Self::Small(rows) => Iter::Small(rows.iter()),
            Self::Large(rows) => Iter::Large(rows.iter()),
        }
    }

    #[inline]
    fn maybe_shrink(&mut self) {
        if let Self::Large(bt) = self {
            if bt.len() < 32 {
                *self = Self::Small(std::mem::take(bt).into_iter().collect());
            }
        }
    }

    #[inline(never)]
    pub fn split_off(&mut self, key: &K) -> Self
    where
        K: Ord,
    {
        let mut res = match self {
            Self::Small(dq) => {
                let idx = dq.partition_point(|(k, _)| k < key);
                Self::Small(dq.split_off(idx))
            }
            Self::Large(bt) => Self::Large(bt.split_off(key)),
        };
        self.maybe_shrink();
        res.maybe_shrink();
        res
    }
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum NoVoter {}

#[inline(never)]
pub fn touch_vec_u64_push(v: &mut Vec<u64>, x: u64) {
    v.push(x);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn split_off_small_preserves_order_and_boundaries() {
        let mut m = L1Map::Small(VecDeque::from([(1u64, 10u64), (3, 30), (5, 50), (7, 70)]));
        let right = m.split_off(&4);
        assert!(matches!(m, L1Map::Small(_)));
        assert!(matches!(right, L1Map::Small(_)));
        assert_eq!(m.into_iter().collect::<Vec<_>>(), vec![(1, 10), (3, 30)]);
        assert_eq!(right.into_iter().collect::<Vec<_>>(), vec![(5, 50), (7, 70)]);
    }

    #[test]
    fn split_off_large_demotes_sides_below_32() {
        let bt: BTreeMap<u64, u64> = (0..50u64).map(|k| (k, k * 2)).collect();
        let mut m = L1Map::Large(bt);
        let right = m.split_off(&10);
        // Left has 10 (< 32) -> demotes to Small; right has 40 (>= 32) -> stays Large.
        assert!(matches!(m, L1Map::Small(_)));
        assert!(matches!(right, L1Map::Large(_)));
        assert_eq!(m.len(), 10);
        assert_eq!(right.len(), 40);
        assert_eq!(m.get(&9), Some(&18));
        assert_eq!(m.get(&10), None);
        assert_eq!(right.get(&10), Some(&20));
        assert_eq!(right.get(&49), Some(&98));
    }

    #[test]
    fn into_iter_partial_drop_releases_remaining_entries() {
        let bt: BTreeMap<u64, u64> = (0..40u64).map(|k| (k, k + 1)).collect();
        let m = L1Map::Large(bt);
        let mut it = m.into_iter();
        assert_eq!(it.next(), Some((0, 1)));
        assert_eq!(it.next(), Some((1, 2)));
        drop(it);

        let dq: VecDeque<(u64, u64)> = (0..10u64).map(|k| (k, k + 1)).collect();
        let mut it2 = L1Map::Small(dq).into_iter();
        assert_eq!(it2.next(), Some((0, 1)));
        drop(it2);
    }
}
