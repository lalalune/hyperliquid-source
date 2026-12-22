    pub fn contains_key(&self, key: &K) -> bool {
        match self {
            Self::Small(rows) => rows.binary_search_by(|(k, _)| k.cmp(key)).is_ok(),
            Self::Large(tree) => tree.contains_key(key),
        }
    }
