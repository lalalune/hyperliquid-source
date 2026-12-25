//! Debug of the small-or-large map with 24-byte rows.
use std::collections::{btree_map, vec_deque, BTreeMap, VecDeque};
use std::fmt;
use std::hint::black_box;

pub enum L1Map<K, V> { Small(VecDeque<(K, V)>), Large(BTreeMap<K, V>) }
pub enum Iter<'a, K, V> { Small(vec_deque::Iter<'a, (K, V)>), Large(btree_map::Iter<'a, K, V>) }
impl<'a, K, V> Iterator for Iter<'a, K, V> {
    type Item = (&'a K, &'a V);
    fn next(&mut self) -> Option<Self::Item> {
        match self { Iter::Small(i) => i.next().map(|(k, v)| (k, v)), Iter::Large(i) => i.next() }
    }
}
impl<K, V> L1Map<K, V> {
    #[inline]
    pub fn iter(&self) -> Iter<'_, K, V> {
        match self { L1Map::Small(q) => Iter::Small(q.iter()), L1Map::Large(m) => Iter::Large(m.iter()) }
    }
}
impl<K: fmt::Debug, V: fmt::Debug> fmt::Debug for L1Map<K, V> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { f.debug_map().entries(self.iter().map(|(k, v)| (k, v))).finish() }
}
pub fn keep() -> usize { black_box(<&L1Map<u64, [u64; 2]> as fmt::Debug>::fmt as fn(&_, &mut fmt::Formatter<'_>) -> _) as usize }
