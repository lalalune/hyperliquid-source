//! Minimal copy of the node 115 base/src/l1_map hybrid map and its borrowing iterator
//! (same definitions as src/node115-base/src/l1_map.rs). Clean-room, MIT.
use std::collections::{btree_map, BTreeMap, VecDeque};

/// Sorted rows in a VecDeque while small, a BTreeMap when large.
pub enum L1Map<K, V> {
    Small(VecDeque<(K, V)>),
    Large(BTreeMap<K, V>),
}

/// The deque arm is variant tag 2 in node 115 (the tree iterator's niche holds 0 and 1).
pub enum Iter<'a, K, V> {
    Small(std::collections::vec_deque::Iter<'a, (K, V)>),
    Large(btree_map::Iter<'a, K, V>),
}

impl<'a, K, V> Iterator for Iter<'a, K, V> {
    type Item = (&'a K, &'a V);
    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        match self {
            Self::Small(rows) => rows.next().map(|(key, value)| (key, value)),
            Self::Large(rows) => rows.next(),
        }
    }
}

impl<K, V> L1Map<K, V> {
    pub fn iter(&self) -> Iter<'_, K, V> {
        match self {
            Self::Small(rows) => Iter::Small(rows.iter()),
            Self::Large(rows) => Iter::Large(rows.iter()),
        }
    }
}
