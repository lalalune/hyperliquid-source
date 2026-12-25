// SPDX-License-Identifier: MIT
//! Ordered map: a sorted ring for few rows, a tree for many.
use std::collections::{btree_map, vec_deque, BTreeMap, VecDeque};

/// The ring variant is declared first.
pub enum L1Map<K, V> {
    Small(VecDeque<(K, V)>),
    Large(BTreeMap<K, V>),
}
pub enum Iter<'a, K, V> {
    Small(vec_deque::Iter<'a, (K, V)>),
    Large(btree_map::Iter<'a, K, V>),
}

/// Binary search of a ring by key; a call to 0x4555b00 in the node.
#[inline(never)]
fn find<K: Ord, V>(rows: &VecDeque<(K, V)>, key: &K) -> Result<usize, usize> { rows.binary_search_by(|r| r.0.cmp(key)) }

impl<K: Ord, V> L1Map<K, V> {
    pub fn get(&self, key: &K) -> Option<&V> {
        match self {
            Self::Small(rows) => { let i = find(rows, key).ok()?; rows.get(i).map(|r| &r.1) }
            Self::Large(tree) => tree.get(key),
        }
    }
    /// Build device: takes the address of `find`, so that it keeps its key argument by reference.
    #[inline(never)]
    pub fn keep() { std::hint::black_box(find::<K, V> as fn(&VecDeque<(K, V)>, &K) -> Result<usize, usize>); }
}
impl<K, V> L1Map<K, V> {
    /// The rows in key order. The adapter makes the iterator a value that is built first and then moved, as in the node.
    pub fn iter(&self) -> impl Iterator<Item = (&K, &V)> {
        let rows = match self { Self::Small(rows) => Iter::Small(rows.iter()), Self::Large(tree) => Iter::Large(tree.iter()) };
        rows.map(|(k, v)| (k, v))
    }
}
impl<'a, K, V> Iterator for Iter<'a, K, V> {
    type Item = (&'a K, &'a V);
    fn next(&mut self) -> Option<(&'a K, &'a V)> {
        match self { Self::Small(rows) => rows.next().map(|(k, v)| (k, v)), Self::Large(tree) => tree.next() }
    }
    fn size_hint(&self) -> (usize, Option<usize>) {
        match self { Self::Small(rows) => rows.size_hint(), Self::Large(tree) => tree.size_hint() }
    }
}
