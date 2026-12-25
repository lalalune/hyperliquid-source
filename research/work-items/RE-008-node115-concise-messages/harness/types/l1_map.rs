//! Node #115 `base/src/l1_map`: a sorted ring that becomes a tree. Only what the compared functions use.
use std::collections::{btree_map, vec_deque, BTreeMap, VecDeque};
pub enum L1Map<K, V> { Small(VecDeque<(K, V)>), Large(BTreeMap<K, V>) }
pub struct Iter<'a, K, V>(Inner<'a, K, V>);
pub enum Inner<'a, K, V> { Small(vec_deque::Iter<'a, (K, V)>), Large(btree_map::Iter<'a, K, V>) }
impl<K, V> L1Map<K, V> {
    pub fn iter(&self) -> Iter<'_, K, V> { Iter(match self { L1Map::Small(rows) => Inner::Small(rows.iter()), L1Map::Large(tree) => Inner::Large(tree.iter()) }) }
    pub fn keys(&self) -> impl Iterator<Item = &K> { self.iter().map(|(k, _)| k) }
}
impl<'a, K, V> Iterator for Iter<'a, K, V> {
    type Item = (&'a K, &'a V);
    #[inline]
    fn next(&mut self) -> Option<Self::Item> { match &mut self.0 { Inner::Small(rows) => rows.next().map(|(k, v)| (k, v)), Inner::Large(tree) => tree.next() } }
    #[inline]
    fn size_hint(&self) -> (usize, Option<usize>) { match &self.0 { Inner::Small(rows) => rows.size_hint(), Inner::Large(tree) => tree.size_hint() } }
}
impl<K: Ord, V> FromIterator<(K, V)> for L1Map<K, V> {
    #[inline]
    fn from_iter<I: IntoIterator<Item = (K, V)>>(rows: I) -> Self { build(rows.into_iter().collect()) }
}
fn build<K: Ord, V>(mut rows: Vec<(K, V)>) -> L1Map<K, V> {
    rows.sort_by(|a, b| a.0.cmp(&b.0));
    if rows.len() <= 64 { L1Map::Small(rows.into()) } else { L1Map::Large(rows.into_iter().collect()) }
}
