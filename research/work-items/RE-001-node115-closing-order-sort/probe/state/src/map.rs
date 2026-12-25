use std::collections::{BTreeMap, VecDeque};

/// A map as a sorted deque or a tree.
pub enum SmallMap<K, V> {
    Flat(VecDeque<(K, V)>),
    Tree(BTreeMap<K, V>),
}

impl<K: Ord, V> SmallMap<K, V> {
    pub fn get(&self, key: &K) -> Option<&V> {
        match self {
            SmallMap::Tree(tree) => tree.get(key),
            SmallMap::Flat(rows) => {
                let found = rows.binary_search_by(|(k, _)| k.cmp(key)).ok();
                found.and_then(|i| rows.get(i)).map(|(_, value)| value)
            }
        }
    }
}

