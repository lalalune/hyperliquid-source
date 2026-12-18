impl<K: Ord, V> L1Map<K, V> {
    #[inline(never)]
    pub fn retain(&mut self, mut keep: impl FnMut(&K, &mut V) -> bool) {
        match self {
            Self::Small(rows) => {
                rows.retain_mut(|(key, value)| keep(key, value));
                self.demote_if_small(MIN_TREE_LEN);
            }
            Self::Large(tree) => {
                tree.retain(keep);
                self.demote_if_small(MIN_TREE_LEN);
            }
        }
    }
}
