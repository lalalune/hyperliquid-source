//! The two-representation map of base/src/l1_map: a deque while small, a B-tree when large.
use std::cmp::Ordering;
use std::collections::{btree_map, vec_deque, BTreeMap, VecDeque};

pub enum Entries<K, V> {
    Small(VecDeque<(K, V)>),
    Large(BTreeMap<K, V>),
}

pub struct L1Map<K, V> {
    entries: Entries<K, V>,
}

pub enum L1MapIter<'a, K, V> {
    Small(vec_deque::Iter<'a, (K, V)>),
    Large(btree_map::Iter<'a, K, V>),
}

impl<'a, K, V> Iterator for L1MapIter<'a, K, V> {
    type Item = (&'a K, &'a V);
    fn next(&mut self) -> Option<Self::Item> {
        match self {
            L1MapIter::Small(entries) => entries.next().map(|(k, v)| (k, v)),
            L1MapIter::Large(entries) => entries.next(),
        }
    }
}

impl<K, V> L1Map<K, V> {
    pub fn len(&self) -> usize {
        match &self.entries {
            Entries::Small(entries) => entries.len(),
            Entries::Large(entries) => entries.len(),
        }
    }

    pub fn iter(&self) -> L1MapIter<'_, K, V> {
        match &self.entries {
            Entries::Small(entries) => L1MapIter::Small(entries.iter()),
            Entries::Large(entries) => L1MapIter::Large(entries.iter()),
        }
    }
}

impl<K: PartialEq, V: PartialEq> PartialEq for L1Map<K, V> {
    fn eq(&self, other: &Self) -> bool {
        self.len() == other.len() && self.iter().eq(other.iter())
    }
}

impl<K: Eq, V: Eq> Eq for L1Map<K, V> {}

impl<K: Ord, V: Ord> PartialOrd for L1Map<K, V> {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl<K: Ord, V: Ord> Ord for L1Map<K, V> {
    fn cmp(&self, other: &Self) -> Ordering {
        self.iter().cmp(other.iter())
    }
}
