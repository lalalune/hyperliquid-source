//! The node's map with two forms, reduced to what the trim uses. The full version is `src/node115-base/src/l1_map.rs`.
use std::collections::{btree_map, vec_deque, BTreeMap, VecDeque};

pub enum L1Map<K, V> {
    Small(VecDeque<(K, V)>),
    Large(BTreeMap<K, V>),
}
impl<K, V> Default for L1Map<K, V> {
    fn default() -> Self {
        Self::Small(VecDeque::new())
    }
}

pub enum IntoIter<K, V> {
    Small(vec_deque::IntoIter<(K, V)>),
    Large(btree_map::IntoIter<K, V>),
}
impl<K, V> Iterator for IntoIter<K, V> {
    type Item = (K, V);
    #[inline]
    fn next(&mut self) -> Option<(K, V)> {
        match self {
            Self::Small(rows) => rows.next(),
            Self::Large(rows) => rows.next(),
        }
    }
}
impl<K, V> IntoIterator for L1Map<K, V> {
    type Item = (K, V);
    type IntoIter = IntoIter<K, V>;
    #[inline]
    fn into_iter(self) -> IntoIter<K, V> {
        match self {
            Self::Small(rows) => IntoIter::Small(rows.into_iter()),
            Self::Large(rows) => IntoIter::Large(rows.into_iter()),
        }
    }
}
