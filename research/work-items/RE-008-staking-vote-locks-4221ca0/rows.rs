use std::collections::vec_deque;

pub enum RowsMut<'a, K, V> {
    Small(vec_deque::IterMut<'a, (K, V)>),
    Large(btree_map::IterMut<'a, K, V>),
}

impl<'a, K, V> Iterator for RowsMut<'a, K, V> {
    type Item = (&'a K, &'a mut V);

    #[inline(never)]
    fn next(&mut self) -> Option<Self::Item> {
        match self {
            Self::Small(rows) => rows.next().map(|(k, v)| (&*k, v)),
            Self::Large(rows) => rows.next(),
        }
    }
}

impl<K: Ord, V> L1Map<K, V> {
    #[inline]
    pub fn iter_mut(&mut self) -> RowsMut<'_, K, V> {
        match self {
            Self::Small(rows) => RowsMut::Small(rows.iter_mut()),
            Self::Large(rows) => RowsMut::Large(rows.iter_mut()),
        }
    }
}
