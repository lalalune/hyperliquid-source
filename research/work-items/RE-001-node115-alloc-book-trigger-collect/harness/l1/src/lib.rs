//! Stand-in for node #115 base/src/l1_map: a sorted ring of up to 64 rows, a BTreeMap above that.
//! Second crate on purpose: as in the node, the conversion crate instantiates these generics.
use std::collections::{btree_map, vec_deque, BTreeMap, VecDeque};
pub enum Store<K, V> { Small(VecDeque<(K, V)>), Large(BTreeMap<K, V>) }
pub struct L1Map<K, V> { store: Store<K, V> }
pub enum IntoIter<K, V> { Small(vec_deque::IntoIter<(K, V)>), Large(btree_map::IntoIter<K, V>) }
impl<K, V> Iterator for IntoIter<K, V> {
    type Item = (K, V);
    fn next(&mut self) -> Option<(K, V)> {
        match self { IntoIter::Small(i) => i.next(), IntoIter::Large(i) => i.next() }
    }
    fn size_hint(&self) -> (usize, Option<usize>) {
        match self { IntoIter::Small(i) => i.size_hint(), IntoIter::Large(i) => i.size_hint() }
    }
}
impl<K, V> IntoIterator for L1Map<K, V> {
    type Item = (K, V);
    type IntoIter = IntoIter<K, V>;
    fn into_iter(self) -> IntoIter<K, V> {
        match self.store { Store::Small(d) => IntoIter::Small(d.into_iter()), Store::Large(m) => IntoIter::Large(m.into_iter()) }
    }
}
impl<K: Ord, V> FromIterator<(K, V)> for L1Map<K, V> {
    #[inline(never)]
    fn from_iter<I: IntoIterator<Item = (K, V)>>(iter: I) -> Self {
        let mut vec: Vec<(K, V)> = iter.into_iter().collect();
        vec.sort_by(|(a, _), (b, _)| a.cmp(b));
        vec.dedup_by(|a, b| if a.0 == b.0 { std::mem::swap(a, b); true } else { false });
        if vec.len() > 64 { L1Map { store: Store::Large(vec.into_iter().collect()) } } else {
            let mut d = VecDeque::from(vec); d.shrink_to_fit(); L1Map { store: Store::Small(d) }
        }
    }
}
