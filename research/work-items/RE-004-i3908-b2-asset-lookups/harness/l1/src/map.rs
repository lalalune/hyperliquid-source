#![forbid(unsafe_code)]
//! Compact dual-representation map container used in node #115 `l1`.

use std::collections::{BTreeMap, VecDeque};

pub enum Map<K, V> {
    Small(VecDeque<(K, V)>),
    Large(BTreeMap<K, V>),
}

impl<K: Ord, V> Map<K, V> {
    #[inline]
    pub fn get(&self, key: &K) -> Option<&V> {
        match self {
            Self::Small(v) => v
                .binary_search_by(|(k, _)| k.cmp(key))
                .ok()
                .and_then(|i| v.get(i))
                .map(|(_, val)| val),
            Self::Large(m) => m.get(key),
        }
    }
}
