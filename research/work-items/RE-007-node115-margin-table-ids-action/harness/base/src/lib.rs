// SPDX-License-Identifier: MIT
#![forbid(unsafe_code)]
//! Ordered map that is a sorted ring buffer while small and a tree when large. The small variant is declared first, in the map and
//! in its owned iterator: the order of the branches in the callers depends on it.
use std::collections::{btree_map, vec_deque, BTreeMap, VecDeque};

enum Store<K, V> {
    Small(VecDeque<(K, V)>),
    Large(BTreeMap<K, V>),
}
pub struct L1Map<K, V> { store: Store<K, V> }
pub enum L1MapIntoIter<K, V> {
    Small(vec_deque::IntoIter<(K, V)>),
    Large(btree_map::IntoIter<K, V>),
}
impl<K, V> Iterator for L1MapIntoIter<K, V> {
    type Item = (K, V);
    fn next(&mut self) -> Option<(K, V)> {
        match self {
            L1MapIntoIter::Large(it) => it.next(),
            L1MapIntoIter::Small(it) => it.next(),
        }
    }
}
impl<K, V> IntoIterator for L1Map<K, V> {
    type Item = (K, V);
    type IntoIter = L1MapIntoIter<K, V>;
    fn into_iter(self) -> L1MapIntoIter<K, V> {
        match self.store {
            Store::Large(m) => L1MapIntoIter::Large(m.into_iter()),
            Store::Small(d) => L1MapIntoIter::Small(d.into_iter()),
        }
    }
}
impl<K: Ord, V> L1Map<K, V> {
    pub fn contains_key(&self, k: &K) -> bool {
        match &self.store {
            Store::Large(m) => m.contains_key(k),
            Store::Small(d) => d.binary_search_by(|e| e.0.cmp(k)).is_ok(),
        }
    }
}
