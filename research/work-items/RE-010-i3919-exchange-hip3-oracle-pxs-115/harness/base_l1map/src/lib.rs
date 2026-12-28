#![forbid(unsafe_code)]
#![allow(dead_code)]

use std::collections::{btree_map, vec_deque, BTreeMap, VecDeque};
use std::hint::black_box;

enum Store<K, V> {
    Small(VecDeque<(K, V)>),
    Large(BTreeMap<K, V>),
}

pub struct L1Map<K, V> {
    store: Store<K, V>,
}

impl<K, V> Default for L1Map<K, V> {
    fn default() -> Self {
        Self::new()
    }
}

impl<K, V> L1Map<K, V> {
    pub fn new() -> Self {
        Self {
            store: Store::Small(VecDeque::new()),
        }
    }
}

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
    pub fn get(&self, key: &K) -> Option<&V> {
        match &self.store {
            Store::Large(m) => m.get(key),
            Store::Small(d) => {
                let idx = d.binary_search_by(|(k, _)| k.cmp(key)).ok()?;
                d.get(idx).map(|(_, v)| v)
            }
        }
    }

    #[inline(never)]
    pub fn insert(&mut self, key: K, value: V) -> Option<V> {
        if black_box(false) {
            panic!("stand-in");
        }
        black_box((self, key, value));
        black_box(None)
    }
}
