use serde::{Serialize, Serializer};
use std::collections::{btree_map, vec_deque, BTreeMap, VecDeque};
/// Sorted association stored as a ring while small and as a tree afterwards.
pub enum Assoc<K, V> { Ring(VecDeque<(K, V)>), Tree(BTreeMap<K, V>) }
impl<K: PartialEq, V: PartialEq> PartialEq for Assoc<K, V> {
    #[inline(never)]
    fn eq(&self, o: &Self) -> bool { self.iter().size_hint().0 == o.iter().size_hint().0 && self.iter().eq(o.iter()) }
}
impl<K, V> Default for Assoc<K, V> { fn default() -> Self { Assoc::Ring(VecDeque::new()) } }
pub enum AssocIter<'a, K, V> { Tree(btree_map::Iter<'a, K, V>), Ring(vec_deque::Iter<'a, (K, V)>) }
impl<'a, K, V> Iterator for AssocIter<'a, K, V> {
    type Item = (&'a K, &'a V);
    fn next(&mut self) -> Option<Self::Item> {
        match self { AssocIter::Tree(t) => t.next(), AssocIter::Ring(r) => r.next().map(|(k, v)| (k, v)) }
    }
    fn size_hint(&self) -> (usize, Option<usize>) {
        match self { AssocIter::Tree(t) => t.size_hint(), AssocIter::Ring(r) => r.size_hint() }
    }
}
impl<K, V> Assoc<K, V> {
    pub fn iter(&self) -> AssocIter<'_, K, V> {
        match self { Assoc::Ring(r) => AssocIter::Ring(r.iter()), Assoc::Tree(t) => AssocIter::Tree(t.iter()) }
    }
}
impl<'a, K: Serialize, V: Serialize> AssocIter<'a, K, V> { pub fn collect_into<S: Serializer>(self, s: S) -> Result<S::Ok, S::Error> { s.collect_seq(self) } }
struct Pairs<I>(I);
impl<I: Iterator> Iterator for Pairs<I> { type Item = I::Item; fn next(&mut self) -> Option<I::Item> { self.0.next() } fn size_hint(&self) -> (usize, Option<usize>) { self.0.size_hint() } }
impl<K: Serialize, V: Serialize> Serialize for Assoc<K, V> {
    #[cfg(not(any(slot, v1, v2, v3, v4, v5, v6)))]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { s.collect_seq(self.iter()) }
    #[cfg(v1)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { s.collect_seq(self.iter().map(|(k, v)| (k, v))) }
    #[cfg(v2)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { match self { Assoc::Ring(r) => s.collect_seq(AssocIter::Ring(r.iter())), Assoc::Tree(t) => s.collect_seq(AssocIter::Tree(t.iter())) } }
    #[cfg(v3)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { self.iter().collect_into(s) }
    #[cfg(v4)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { let it = self.iter(); s.collect_seq(Pairs(it)) }
    #[cfg(v5)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { let it = self.iter(); let it = it; s.collect_seq(it.into_iter()) }
    #[cfg(v6)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { s.collect_seq(self.iter().enumerate().map(|(_, x)| x)) }
    #[cfg(slot)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { let mut it = Some(self.iter()); s.collect_seq(it.take().unwrap()) }
}

