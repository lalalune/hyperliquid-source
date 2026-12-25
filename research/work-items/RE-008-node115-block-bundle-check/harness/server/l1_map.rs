//! Node #115 `base/src/l1_map`: a sorted ring that becomes a tree. Only what the compared functions use.
use std::collections::{btree_map, vec_deque, BTreeMap, VecDeque};
pub enum L1Map<K, V> { Small(VecDeque<(K, V)>), Large(BTreeMap<K, V>) }
pub struct Iter<'a, K, V>(Inner<'a, K, V>);
pub enum Inner<'a, K, V> { Small(vec_deque::Iter<'a, (K, V)>), Large(btree_map::Iter<'a, K, V>) }
impl<K, V> L1Map<K, V> {
    pub fn iter(&self) -> Iter<'_, K, V> { Iter(match self { L1Map::Small(rows) => Inner::Small(rows.iter()), L1Map::Large(tree) => Inner::Large(tree.iter()) }) }
}
impl<'a, K, V> Iterator for Iter<'a, K, V> {
    type Item = (&'a K, &'a V);
    fn next(&mut self) -> Option<Self::Item> { match &mut self.0 { Inner::Small(rows) => rows.next().map(|(k, v)| (k, v)), Inner::Large(tree) => tree.next() } }
}
impl<K, V> DoubleEndedIterator for Iter<'_, K, V> {
    fn next_back(&mut self) -> Option<Self::Item> { match &mut self.0 { Inner::Small(rows) => rows.next_back().map(|(k, v)| (k, v)), Inner::Large(tree) => tree.next_back() } }
}
