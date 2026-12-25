use std::collections::{btree_map, vec_deque, BTreeMap, VecDeque};
pub(crate) enum L1Map<K, V> {
    Small(VecDeque<(K, V)>),
    Large(BTreeMap<K, V>),
}

pub(crate) enum IterMut<'a, K, V> {
    Small(vec_deque::IterMut<'a, (K, V)>),
    Large(btree_map::IterMut<'a, K, V>),
}

impl<'a, K, V> Iterator for IterMut<'a, K, V> {
    type Item = (&'a K, &'a mut V);
    fn next(&mut self) -> Option<Self::Item> {
        match self {
            Self::Small(d) => d.next().map(|(k, v)| (&*k, v)),
            Self::Large(t) => t.next(),
        }
    }
    fn size_hint(&self) -> (usize, Option<usize>) {
        match self {
            Self::Small(d) => d.size_hint(),
            Self::Large(t) => t.size_hint(),
        }
    }
}

impl<K, V> L1Map<K, V> {
    #[inline]
    pub fn iter_mut(&mut self) -> IterMut<'_, K, V> {
        match self {
            Self::Small(d) => IterMut::Small(d.iter_mut()),
            Self::Large(m) => IterMut::Large(m.iter_mut()),
        }
    }
}

impl<K> L1Map<K, super::Row> {
    pub fn pairs_mut(&mut self) -> impl Iterator<Item = &mut super::Pair> {
        self.iter_mut().map(|(_, r)| &mut r.pair)
    }
}
