//! The ring-or-tree map of `src/node115-base/src/l1_map.rs`, reduced to what its writer needs: a sorted ring while it is
//! small, a tree when it is large, written as a sequence of pairs.
use serde::{Serialize, Serializer};
use std::collections::{btree_map, vec_deque, BTreeMap, VecDeque};

pub enum L1Map<K, V> { Small(VecDeque<(K, V)>), Large(BTreeMap<K, V>) }
pub enum Iter<'a, K, V> { Small(vec_deque::Iter<'a, (K, V)>), Large(btree_map::Iter<'a, K, V>) }
impl<'a, K, V> Iterator for Iter<'a, K, V> {
    type Item = (&'a K, &'a V);
    fn next(&mut self) -> Option<Self::Item> {
        match self { Iter::Small(e) => e.next().map(|(k, v)| (k, v)), Iter::Large(e) => e.next() }
    }
    fn size_hint(&self) -> (usize, Option<usize>) { match self { Iter::Small(e) => e.size_hint(), Iter::Large(e) => e.size_hint() } }
}
impl<K, V> L1Map<K, V> {
    pub fn iter(&self) -> Iter<'_, K, V> { match self { L1Map::Small(e) => Iter::Small(e.iter()), L1Map::Large(e) => Iter::Large(e.iter()) } }
}
impl<K: Serialize, V: Serialize> Serialize for L1Map<K, V> {
    #[inline]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { s.collect_seq(self.iter()) }
}
