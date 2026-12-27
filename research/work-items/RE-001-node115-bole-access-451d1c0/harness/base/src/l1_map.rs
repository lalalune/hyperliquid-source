//! Compact ring-or-tree map storage matching node #115 `L1Map<K, V>`.
#![forbid(unsafe_code)]

use std::collections::{BTreeMap, VecDeque};

#[derive(Clone)]
pub enum L1Map<K, V> {
    Small(VecDeque<(K, V)>),
    Large(BTreeMap<K, V>),
}

impl<K: Ord, V> L1Map<K, V> {
    pub fn get(&self, key: &K) -> Option<&V> {
        match self {
            Self::Small(deque) => search(deque, key)
                .ok()
                .and_then(|idx| deque.get(idx).map(|(_, v)| v)),
            Self::Large(map) => map.get(key),
        }
    }
}

#[inline]
fn search<K: Ord, V>(deque: &VecDeque<(K, V)>, key: &K) -> Result<usize, usize> {
    deque.binary_search_by(|(k, _)| k.cmp(key))
}
