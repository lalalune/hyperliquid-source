#![forbid(unsafe_code)]
//! Ordered map kept as a ring of pairs while small and as a B-tree when large.
use serde::{Serialize, Serializer};
use std::collections::{btree_map, vec_deque, BTreeMap, VecDeque};

pub enum SmallMap<K, V> {
    Tree(BTreeMap<K, V>),
    Ring(VecDeque<(K, V)>),
}

enum Inner<'a, K, V> {
    Tree(btree_map::Iter<'a, K, V>),
    Ring(vec_deque::Iter<'a, (K, V)>),
}
pub struct Iter<'a, K, V>(Inner<'a, K, V>);

impl<'a, K, V> Iterator for Iter<'a, K, V> {
    type Item = (&'a K, &'a V);
    fn next(&mut self) -> Option<Self::Item> {
        match &mut self.0 {
            Inner::Tree(it) => it.next(),
            Inner::Ring(it) => it.next().map(|(k, v)| (k, v)),
        }
    }
    fn size_hint(&self) -> (usize, Option<usize>) {
        match &self.0 {
            Inner::Tree(it) => it.size_hint(),
            Inner::Ring(it) => it.size_hint(),
        }
    }
}

impl<K, V> SmallMap<K, V> {
    #[inline]
    pub fn iter(&self) -> Iter<'_, K, V> {
        Iter(match self {
            SmallMap::Tree(m) => Inner::Tree(m.iter()),
            SmallMap::Ring(d) => Inner::Ring(d.iter()),
        })
    }
}

impl<K: Serialize, V: Serialize> Serialize for SmallMap<K, V> {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_map(self.iter())
    }
}

impl<K, V> Default for SmallMap<K, V> {
    fn default() -> Self {
        SmallMap::Ring(VecDeque::new())
    }
}

impl<K, V> SmallMap<K, V> {
    pub fn len(&self) -> usize {
        match self {
            SmallMap::Tree(m) => m.len(),
            SmallMap::Ring(d) => d.len(),
        }
    }
}

impl<K: PartialEq, V: PartialEq> PartialEq for SmallMap<K, V> {
    #[inline(never)]
    fn eq(&self, other: &Self) -> bool {
        self.len() == other.len() && self.iter().eq(other.iter())
    }
}

pub mod book {
    use serde::Serialize;
    use std::collections::VecDeque;

    #[derive(Serialize, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
    pub struct PriorityRate(pub u32);
    #[derive(Serialize, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
    pub struct PriorityKey {
        pub r: PriorityRate,
        pub o: u64,
    }
    #[derive(Serialize, Clone, Copy, PartialEq, Eq)]
    pub struct Time(pub [u32; 3]);
    #[derive(Serialize, Clone, PartialEq, Eq)]
    pub struct PriorityDequeEntry {
        pub t: Time,
        pub k: PriorityKey,
    }

    /// Build device: node 115 calls a separate 9-byte `len == 0` test
    /// (0x452a880) from every level writer and keeps the unused call made
    /// while counting fields, so the test stays out of line here.
    #[inline(never)]
    pub fn deque_is_empty<T>(q: &VecDeque<T>) -> bool {
        q.is_empty()
    }
}
