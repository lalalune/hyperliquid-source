//! `L1Map` lookup.
use std::collections::{BTreeMap, VecDeque};

pub enum L1Map<K, V> {
    Small(VecDeque<(K, V)>),
    Large(BTreeMap<K, V>),
}
impl<K: Ord, V> L1Map<K, V> {
    pub fn get(&self, key: &K) -> Option<&V> {
        match self {
            Self::Small(rows) => {
                let i = rows.binary_search_by(|(k, _)| k.cmp(key)).ok()?;
                rows.get(i).map(|(_, v)| v)
            }
            Self::Large(map) => map.get(key),
        }
    }
}
