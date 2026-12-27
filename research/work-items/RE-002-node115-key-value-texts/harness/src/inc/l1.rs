// The node's map type: a ring of sorted rows, or a tree. Names are descriptive; the layout and the iterators follow the target.
// The iterators have no inline hints: with `#[inline]` on `next` other bodies come out.
use std::collections::{BTreeMap, VecDeque, btree_map, vec_deque};
use std::hint::black_box as b;
use std::iter::FusedIterator;
#[derive(Clone)]
pub enum L1Map<K, V> { Small(VecDeque<(K, V)>), Large(BTreeMap<K, V>) }
pub enum Iter<'a, K, V> { Small(vec_deque::Iter<'a, (K, V)>), Large(btree_map::Iter<'a, K, V>) }
impl<'a, K, V> Iterator for Iter<'a, K, V> {
    type Item = (&'a K, &'a V);
    fn next(&mut self) -> Option<Self::Item> { match self { Self::Small(r) => r.next().map(|(k, v)| (k, v)), Self::Large(r) => r.next() } }
    fn size_hint(&self) -> (usize, Option<usize>) { match self { Self::Small(r) => r.size_hint(), Self::Large(r) => r.size_hint() } }
}
pub enum IntoIter<K, V> { Small(vec_deque::IntoIter<(K, V)>), Large(btree_map::IntoIter<K, V>) }
impl<K, V> Iterator for IntoIter<K, V> {
    type Item = (K, V);
    fn next(&mut self) -> Option<Self::Item> { match self { Self::Small(r) => r.next(), Self::Large(r) => r.next() } }
    fn size_hint(&self) -> (usize, Option<usize>) { match self { Self::Small(r) => r.size_hint(), Self::Large(r) => r.size_hint() } }
}
// `flat_map` in the node never clears a finished iterator, so the owning iterator is fused.
impl<K, V> FusedIterator for Iter<'_, K, V> {}
impl<K, V> FusedIterator for IntoIter<K, V> {}
impl<K, V> IntoIterator for L1Map<K, V> {
    type Item = (K, V);
    type IntoIter = IntoIter<K, V>;
    fn into_iter(self) -> IntoIter<K, V> { match self { Self::Small(r) => IntoIter::Small(r.into_iter()), Self::Large(r) => IntoIter::Large(r.into_iter()) } }
}
impl<K, V> L1Map<K, V> {
    pub fn iter(&self) -> Iter<'_, K, V> { match self { Self::Small(r) => Iter::Small(r.iter()), Self::Large(r) => Iter::Large(r.iter()) } }
}
