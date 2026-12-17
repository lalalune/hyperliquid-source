//! Ordered map that is a ring while small and a tree once large.
use std::collections::{btree_map, vec_deque, BTreeMap, VecDeque};

/// Small maps are a ring of entries, large ones a tree.
pub enum L1Map<K, V> {
    Tree(BTreeMap<K, V>),
    Ring(VecDeque<(K, V)>),
}
pub struct L1Iter<'a, K, V>(Inner<'a, K, V>);
enum Inner<'a, K, V> {
    Ring(vec_deque::Iter<'a, (K, V)>),
    Tree(btree_map::Iter<'a, K, V>),
}
impl<K, V> L1Map<K, V> {
    pub fn iter(&self) -> L1Iter<'_, K, V> {
        L1Iter(match self {
            L1Map::Tree(t) => Inner::Tree(t.iter()),
            L1Map::Ring(r) => Inner::Ring(r.iter()),
        })
    }
}
impl<'a, K, V> Iterator for L1Iter<'a, K, V> {
    type Item = (&'a K, &'a V);
    fn next(&mut self) -> Option<Self::Item> {
        match &mut self.0 {
            Inner::Tree(t) => t.next(),
            Inner::Ring(r) => r.next().map(|(k, v)| (k, v)),
        }
    }
}
