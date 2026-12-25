//! Ordered map: a sorted ring while small, a tree when large.
use std::collections::{BTreeMap, VecDeque, btree_map, vec_deque};

pub enum L1Map<K, V> { Small(VecDeque<(K, V)>), Large(BTreeMap<K, V>) }
pub enum L1MapIter<'a, K, V> { Small(vec_deque::Iter<'a, (K, V)>), Large(btree_map::Iter<'a, K, V>) }

impl<'a, K, V> Iterator for L1MapIter<'a, K, V> {
    type Item = (&'a K, &'a V);
    fn next(&mut self) -> Option<Self::Item> {
        match self { Self::Small(it) => it.next().map(|(k, v)| (k, v)), Self::Large(it) => it.next() }
    }
    fn size_hint(&self) -> (usize, Option<usize>) {
        match self { Self::Small(it) => it.size_hint(), Self::Large(it) => it.size_hint() }
    }
}
impl<K, V> L1Map<K, V> {
    #[inline]
    pub fn iter(&self) -> L1MapIter<'_, K, V> {
        match self { Self::Small(d) => L1MapIter::Small(d.iter()), Self::Large(m) => L1MapIter::Large(m.iter()) }
    }
    /// Without `#[inline]`: the call is inlined after the link step only, which decides the order of the stores in the caller.
    pub fn keys(&self) -> impl Iterator<Item = &K> { self.iter().map(|(k, _)| k) }
}
