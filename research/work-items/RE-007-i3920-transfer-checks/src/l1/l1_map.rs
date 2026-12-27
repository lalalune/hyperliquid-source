//! Map that is a sorted ring while small and a tree when large.
use std::collections::{BTreeMap, VecDeque};

pub enum L1Map<K, V> {
    Small(VecDeque<(K, V)>),
    Large(BTreeMap<K, V>),
}

impl<K: Ord, V> L1Map<K, V> {
    pub fn get(&self, key: &K) -> Option<&V> {
        match self {
            Self::Small(ring) => {
                let i = ring.binary_search_by(|row| row.0.cmp(key)).ok()?;
                ring.get(i).map(|row| &row.1)
            }
            Self::Large(tree) => tree.get(key),
        }
    }
}
