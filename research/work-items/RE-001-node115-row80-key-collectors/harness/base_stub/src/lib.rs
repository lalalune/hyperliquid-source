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

    #[inline]
    pub fn keys(&self) -> impl Iterator<Item = &K> {
        self.iter().map(|(k, _)| k)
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

