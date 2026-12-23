use serde::{Serialize, Serializer};
use std::collections::{btree_map, vec_deque, BTreeMap, VecDeque};
/// Sorted association stored as a ring while small and as a tree afterwards.
pub enum Assoc<K, V> { Ring(VecDeque<(K, V)>), Tree(BTreeMap<K, V>) }
impl<K: PartialEq, V: PartialEq> PartialEq for Assoc<K, V> {
    #[inline(never)]
    fn eq(&self, o: &Self) -> bool { self.iter().size_hint().0 == o.iter().size_hint().0 && self.iter().eq(o.iter()) }
}
impl<K, V> Default for Assoc<K, V> { fn default() -> Self { Assoc::Ring(VecDeque::new()) } }
/// The ring variant is declared first: the target's loops test for the end in each arm only in this order.
pub enum AssocIter<'a, K, V> { Ring(vec_deque::Iter<'a, (K, V)>), Tree(btree_map::Iter<'a, K, V>) }
impl<'a, K, V> Iterator for AssocIter<'a, K, V> {
    type Item = (&'a K, &'a V);
    #[cfg(not(early))]
    fn next(&mut self) -> Option<Self::Item> {
        match self { AssocIter::Tree(t) => t.next(), AssocIter::Ring(r) => r.next().map(|(k, v)| (k, v)) }
    }
    #[cfg(early)]
    fn next(&mut self) -> Option<Self::Item> {
        match self { AssocIter::Tree(t) => t.next(), AssocIter::Ring(r) => { let (k, v) = r.next()?; Some((k, v)) } }
    }
    fn size_hint(&self) -> (usize, Option<usize>) {
        match self { AssocIter::Tree(t) => t.size_hint(), AssocIter::Ring(r) => r.size_hint() }
    }
}
impl<K, V> Assoc<K, V> {
    #[inline]
    pub fn iter(&self) -> AssocIter<'_, K, V> { match self { Assoc::Tree(t) => AssocIter::Tree(t.iter()), Assoc::Ring(r) => AssocIter::Ring(r.iter()) } }
}
impl<K: Serialize, V: Serialize> Serialize for Assoc<K, V> {
    /// The iterator passes through one optional slot before the loop takes it.
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { let mut it = Some(self.iter()); s.collect_seq(it.take().unwrap()) }
}

/// Insertion-ordered buckets: a hash word, then the key and the value.
pub struct Bucket<K, V> { hash: u64, key: K, value: V }
pub struct Buckets<K, V>(Vec<Bucket<K, V>>);
impl<K: Serialize, V: Serialize> Serialize for Buckets<K, V> {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { s.collect_seq(BucketIter(self.0.iter())) }
}
pub struct BucketIter<'a, K, V>(std::slice::Iter<'a, Bucket<K, V>>);
impl<'a, K, V> Iterator for BucketIter<'a, K, V> {
    type Item = (&'a K, &'a V);
    fn next(&mut self) -> Option<Self::Item> { match self.0.next() { Some(b) => Some((&b.key, &b.value)), None => None } }
    fn size_hint(&self) -> (usize, Option<usize>) { self.0.size_hint() }
}
