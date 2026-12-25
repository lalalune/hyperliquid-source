//! The map as a struct around its two layouts; iterator shape as in packet RE-001-i3914-vote-quorums.
use std::collections::{btree_map, vec_deque, BTreeMap, VecDeque};
pub enum Rep<K, V> { Small(VecDeque<(K, V)>), Large(BTreeMap<K, V>) }
pub struct L1Map<K, V>(pub Rep<K, V>);
pub enum Entries<'a, K, V> { Small(vec_deque::Iter<'a, (K, V)>), Large(btree_map::Iter<'a, K, V>) }
impl<'a, K, V> Iterator for Entries<'a, K, V> {
    type Item = (&'a K, &'a V);
    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        match self { Entries::Small(e) => e.next().map(|(k, v)| (k, v)), Entries::Large(e) => e.next() }
    }
    #[inline]
    fn size_hint(&self) -> (usize, Option<usize>) {
        match self { Entries::Small(e) => e.size_hint(), Entries::Large(e) => e.size_hint() }
    }
}
pub struct MapIter<'a, K, V> { entries: Entries<'a, K, V> }
impl<'a, K, V> Iterator for MapIter<'a, K, V> {
    type Item = (&'a K, &'a V);
    #[inline]
    fn next(&mut self) -> Option<Self::Item> { self.entries.next() }
    #[inline]
    fn size_hint(&self) -> (usize, Option<usize>) { self.entries.size_hint() }
}
impl<K, V> L1Map<K, V> {
    pub fn iter(&self) -> MapIter<'_, K, V> {
        MapIter { entries: match &self.0 { Rep::Small(e) => Entries::Small(e.iter()), Rep::Large(e) => Entries::Large(e.iter()) } }
    }
    pub fn keys(&self) -> impl Iterator<Item = &K> { self.iter().map(|(k, _)| k) }
    pub fn values(&self) -> impl Iterator<Item = &V> { self.iter().map(|(_, v)| v) }
}
impl<'a, K, V> IntoIterator for &'a L1Map<K, V> {
    type Item = (&'a K, &'a V);
    type IntoIter = MapIter<'a, K, V>;
    fn into_iter(self) -> MapIter<'a, K, V> { self.iter() }
}
