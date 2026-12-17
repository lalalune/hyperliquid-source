use std::collections::{BTreeMap, VecDeque};

/// A map from asset to value, as a sorted deque or a tree.
pub enum AssetMap<V> {
    Flat(VecDeque<(u64, V)>),
    Tree(BTreeMap<u64, V>),
}

impl<V> AssetMap<V> {
    #[inline(never)]
    pub fn search(rows: &VecDeque<(u64, V)>, key: &u64) -> Result<usize, usize> {
        rows.binary_search_by(|(asset, _)| asset.cmp(key))
    }

    pub fn get(&self, key: &u64) -> Option<&V> {
        match self {
            AssetMap::Tree(tree) => tree.get(key),
            AssetMap::Flat(rows) => {
                let found = Self::search(rows, key).ok();
                found.and_then(|i| rows.get(i)).map(|(_, value)| value)
            }
        }
    }
}
