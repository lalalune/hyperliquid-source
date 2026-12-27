//! Borrowing iterator over both forms of an `L1Map`.
use crate::l1_map::L1Map;
use std::collections::{btree_map, vec_deque};

pub enum Iter<'a, K, V> {
    Large(btree_map::Iter<'a, K, V>),
    Small(vec_deque::Iter<'a, (K, V)>),
}

impl<'a, K, V> Iterator for Iter<'a, K, V> {
    type Item = (&'a K, &'a V);

    fn next(&mut self) -> Option<Self::Item> {
        match self {
            Iter::Small(rows) => rows.next().map(|(k, v)| (k, v)),
            Iter::Large(tree) => tree.next(),
        }
    }
}

pub fn iter<K, V>(map: &L1Map<K, V>) -> Iter<'_, K, V> {
    match map {
        L1Map::Small(rows) => Iter::Small(rows.iter()),
        L1Map::Large(tree) => Iter::Large(tree.iter()),
    }
}
