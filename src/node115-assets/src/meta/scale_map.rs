#![forbid(unsafe_code)]
//! Compact dual-representation map and set containers used in node #115 `l1`.

use std::collections::{BTreeMap, VecDeque};

#[derive(Clone, Debug)]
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

/// Parameter table for the clamped token scaling path at #115 0x3c49220.
pub type TokenScaleParameters = Map<u64, u64>;
