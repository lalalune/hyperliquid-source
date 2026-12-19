impl<K: Ord, V> L1Map<K, V> {
    pub fn pop_first(&mut self) -> Option<(K, V)> {
        let first = match self {
            Self::Small(rows) => rows.pop_front(),
            Self::Large(tree) => tree.pop_first(),
        };
        self.demote_if_small(MIN_TREE_LEN);
        first
    }
}
