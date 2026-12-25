//! Ring-or-tree map with sorted rows, independent stand-in.
use std::collections::{btree_map, vec_deque, BTreeMap, VecDeque};
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Address(pub [u8; 20]);
pub enum Rows<K, V> {
    Small(VecDeque<(K, V)>),
    Large(BTreeMap<K, V>),
}
pub struct L1Map<K, V>(pub Rows<K, V>);
pub enum Inner<'a, K, V> {
    Small(vec_deque::Iter<'a, (K, V)>),
    Large(btree_map::Iter<'a, K, V>),
}
pub struct Iter<'a, K, V>(pub Inner<'a, K, V>);
impl<K, V> L1Map<K, V> {
    pub fn iter(&self) -> Iter<'_, K, V> {
        let inner = match &self.0 {
            Rows::Small(d) => Inner::Small(d.iter()),
            Rows::Large(m) => Inner::Large(m.iter()),
        };
        Iter(inner)
    }
}
impl<'a, K, V> Iterator for Iter<'a, K, V> {
    type Item = (&'a K, &'a V);
    fn next(&mut self) -> Option<Self::Item> {
        match &mut self.0 {
            Inner::Small(i) => i.next().map(|(k, v)| (k, v)),
            Inner::Large(i) => i.next(),
        }
    }
    fn size_hint(&self) -> (usize, Option<usize>) {
        match &self.0 {
            Inner::Small(i) => i.size_hint(),
            Inner::Large(i) => i.size_hint(),
        }
    }
}
