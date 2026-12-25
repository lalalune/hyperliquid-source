// SPDX-License-Identifier: MIT
//! Ring or tree map.
use std::collections::{btree_map, vec_deque, BTreeMap, VecDeque};

/// Map that keeps few rows in a ring and many in a tree; the ring variant is declared first.
pub enum L1Map<K, V> {
    Small(VecDeque<(K, V)>),
    Large(BTreeMap<K, V>),
}
pub enum Iter<'a, K, V> {
    Small(vec_deque::Iter<'a, (K, V)>),
    Large(btree_map::Iter<'a, K, V>),
}
impl<K, V> L1Map<K, V> {
    pub fn iter(&self) -> Iter<'_, K, V> {
        match self {
            Self::Small(rows) => Iter::Small(rows.iter()),
            Self::Large(tree) => Iter::Large(tree.iter()),
        }
    }
}
impl<'a, K, V> Iterator for Iter<'a, K, V> {
    type Item = (&'a K, &'a V);
    fn next(&mut self) -> Option<(&'a K, &'a V)> {
        match self {
            Self::Small(rows) => rows.next().map(|(k, v)| (k, v)),
            Self::Large(tree) => tree.next(),
        }
    }
    fn size_hint(&self) -> (usize, Option<usize>) {
        match self {
            Self::Small(rows) => rows.size_hint(),
            Self::Large(tree) => tree.size_hint(),
        }
    }
}

