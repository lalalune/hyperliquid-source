//! Lookup slice of the node's hybrid map: a sorted ring when small, a tree when large.
use std::collections::{BTreeMap, VecDeque};

pub enum L1Map<K, V> {
    Small(VecDeque<(K, V)>),
    Large(BTreeMap<K, V>),
}

impl<K: Ord, V> L1Map<K, V> {
    #[inline]
    pub fn get(&self, key: &K) -> Option<&V> {
        match self {
            Self::Small(rows) => rows
                .binary_search_by(|(k, _)| k.cmp(key))
                .ok()
                .and_then(|i| rows.get(i).map(|(_, v)| v)),
            Self::Large(rows) => rows.get(key),
        }
    }
}
