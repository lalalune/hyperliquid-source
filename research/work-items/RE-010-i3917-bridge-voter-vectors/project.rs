#[inline]
fn key_set<K: Ord + Clone, V>(m: &L1Map<K, V>) -> BTreeSet<K> {
    m.iter().map(|(k, _)| k).cloned().collect()
}
