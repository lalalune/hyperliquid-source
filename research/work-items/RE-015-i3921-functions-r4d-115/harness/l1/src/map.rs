//! The ring or tree map of the chain state. A module of its own, so a codegen unit of its own.
use std::collections::{BTreeMap, VecDeque};

pub enum L1Map<K, V> {
    Ring(VecDeque<(K, V)>),
    Tree(BTreeMap<K, V>),
}
impl<K: Ord, V> L1Map<K, V> {
    pub fn get(&self, key: &K) -> Option<&V> {
        match self {
            L1Map::Ring(rows) => rows.binary_search_by(|row| row.0.cmp(key)).ok().map(|i| &rows[i].1),
            L1Map::Tree(tree) => tree.get(key),
        }
    }
    pub fn contains_key(&self, key: &K) -> bool {
        match self {
            L1Map::Ring(rows) => rows.binary_search_by(|row| row.0.cmp(key)).is_ok(),
            L1Map::Tree(tree) => tree.contains_key(key),
        }
    }
}
