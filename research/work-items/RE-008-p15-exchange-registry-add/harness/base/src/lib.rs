pub struct L1Map<K, V> { inner: Vec<(K, V)>, extra: [u64; 3] }

impl<K: Ord, V> L1Map<K, V> {
    #[inline(never)]
    pub fn insert(&mut self, k: K, v: V) -> Option<V> {
        self.extra[0] += 1;
        match self.inner.binary_search_by(|(a, _)| a.cmp(&k)) {
            Ok(i) => Some(std::mem::replace(&mut self.inner[i].1, v)),
            Err(i) => { self.inner.insert(i, (k, v)); None }
        }
    }
}
