
// Both variants delegate to fused iterators and cannot reset on None.
impl<K, V> std::iter::FusedIterator for Iter<'_, K, V> {}

impl<K, V> L1Map<K, V> {
    pub fn keys(&self) -> impl Iterator<Item = &K> {
        self.iter().map(|(key, _)| key)
    }
}
