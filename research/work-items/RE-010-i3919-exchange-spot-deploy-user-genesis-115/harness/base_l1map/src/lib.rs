#![forbid(unsafe_code)]
#![allow(dead_code)]

use std::collections::{BTreeMap, VecDeque};

enum Store<K, V> {
    Small(VecDeque<(K, V)>),
    Large(BTreeMap<K, V>),
}

pub struct L1Map<K, V> {
    store: Store<K, V>,
}

impl<K: Ord, V> L1Map<K, V> {
    pub fn contains_key(&self, key: &K) -> bool {
        match &self.store {
            Store::Small(d) => d.binary_search_by(|(k, _)| k.cmp(key)).is_ok(),
            Store::Large(m) => m.contains_key(key),
        }
    }
}
