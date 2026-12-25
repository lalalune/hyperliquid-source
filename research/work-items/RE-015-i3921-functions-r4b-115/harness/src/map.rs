//! Map that is a sorted ring while small and a tree when large. The tag is the niche of the ring capacity.
use std::collections::{BTreeMap, VecDeque, btree_map, vec_deque};

pub enum L1Map<K, V> {
    Ring(VecDeque<(K, V)>),
    Tree(BTreeMap<K, V>),
}
pub enum Entries<K, V, T, R> {
    Tree(T),
    Ring(R),
    #[allow(dead_code)]
    Never(std::convert::Infallible, std::marker::PhantomData<(K, V)>),
}
impl<'a, K: 'a, V: 'a, T: Iterator<Item = (&'a K, &'a V)>, R: Iterator<Item = &'a (K, V)>> Iterator for Entries<K, V, T, R> {
    type Item = (&'a K, &'a V);
    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        match self {
            Self::Tree(i) => i.next(),
            Self::Ring(i) => i.next().map(|e| (&e.0, &e.1)),
            Self::Never(..) => None,
        }
    }
}
impl<K: Copy, V> L1Map<K, V> {
    pub fn pairs(&self) -> impl Iterator<Item = (K, &V)> {
        self.iter().map(|(k, v)| (*k, v))
    }
}
impl<K, V> L1Map<K, V> {
    pub fn get(&self, key: &K) -> Option<&V>
    where
        K: Ord,
    {
        match self {
            Self::Ring(r) => r.binary_search_by(|e| e.0.cmp(key)).ok().and_then(|i| r.get(i)).map(|e| &e.1),
            Self::Tree(t) => t.get(key),
        }
    }
    #[inline]
    pub fn iter(&self) -> Entries<K, V, btree_map::Iter<'_, K, V>, vec_deque::Iter<'_, (K, V)>> {
        match self {
            Self::Ring(r) => Entries::Ring(r.iter()),
            Self::Tree(t) => Entries::Tree(t.iter()),
        }
    }
}
