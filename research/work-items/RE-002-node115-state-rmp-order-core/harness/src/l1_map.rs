// `base/src/l1_map`: a sorted ring while small, a tree when large; written as pairs. Included as a module of its own or, with `l1book`, into the
// module of the user records: rustc places a method into the codegen unit of the module that declares its type.
use serde::Serializer;
#[allow(unused_imports)] use serde::Serialize;
use std::collections::{btree_map, vec_deque, BTreeMap, VecDeque};
#[derive(Clone)] pub enum L1Map<K, V> { Small(VecDeque<(K, V)>), Large(BTreeMap<K, V>) }
impl<K, V> Default for L1Map<K, V> { fn default() -> Self { Self::Small(VecDeque::new()) } }
pub struct Iter<'a, K, V> { entries: Entries<'a, K, V> }
enum Entries<'a, K, V> { Small(vec_deque::Iter<'a, (K, V)>), Large(btree_map::Iter<'a, K, V>) }
impl<'a, K, V> Iterator for Entries<'a, K, V> {
    type Item = (&'a K, &'a V);
    fn next(&mut self) -> Option<Self::Item> { match self { Entries::Small(e) => e.next().map(|(k, v)| (k, v)), Entries::Large(e) => e.next() } }
    fn size_hint(&self) -> (usize, Option<usize>) { match self { Entries::Small(e) => e.size_hint(), Entries::Large(e) => e.size_hint() } }
}
impl<'a, K, V> Iterator for Iter<'a, K, V> {
    type Item = (&'a K, &'a V);
    fn next(&mut self) -> Option<Self::Item> { self.entries.next() }
    fn size_hint(&self) -> (usize, Option<usize>) { self.entries.size_hint() }
}
impl<K, V> L1Map<K, V> {
    pub fn len(&self) -> usize { match self { L1Map::Small(e) => e.len(), L1Map::Large(e) => e.len() } }
    pub fn iter(&self) -> Iter<'_, K, V> { Iter { entries: match self { L1Map::Small(e) => Entries::Small(e.iter()), L1Map::Large(e) => Entries::Large(e.iter()) } } }
}
impl<K: PartialEq, V: PartialEq> PartialEq for L1Map<K, V> {
    #[inline(never)]
    fn eq(&self, other: &Self) -> bool { self.len() == other.len() && self.iter().eq(other.iter()) }
}
impl<K: Serialize, V: Serialize> Serialize for L1Map<K, V> {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { s.collect_seq(self.iter()) }
}

impl<K: Ord, V> FromIterator<(K, V)> for L1Map<K, V> {
    fn from_iter<I: IntoIterator<Item = (K, V)>>(iter: I) -> Self {
        let mut entries: Vec<(K, V)> = iter.into_iter().collect();
        entries.sort_by(|a, b| a.0.cmp(&b.0));
        entries.dedup_by(|a, b| a.0 == b.0);
        if entries.len() > 64 { L1Map::Large(entries.into_iter().collect()) } else { L1Map::Small(VecDeque::from(entries)) }
    }
}
