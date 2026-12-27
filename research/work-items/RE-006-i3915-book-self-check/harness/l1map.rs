//! MIT. Ordered map: a ring while small, a tree once large.
use std::collections::{btree_map, vec_deque, BTreeMap, VecDeque};
pub enum L1Map<K, V> {
    Tree(BTreeMap<K, V>),
    Ring(VecDeque<(K, V)>),
}
pub struct Iter<'a, K, V>(Inner<'a, K, V>);
enum Inner<'a, K, V> {
    Tree(btree_map::Iter<'a, K, V>),
    Ring(vec_deque::Iter<'a, (K, V)>),
}
impl<'a, K, V> Iterator for Iter<'a, K, V> {
    type Item = (&'a K, &'a V);
    fn next(&mut self) -> Option<Self::Item> {
        match &mut self.0 {
            Inner::Tree(t) => tree_next(t),
            Inner::Ring(r) => r.next().map(|(k, v)| (k, v)),
        }
    }
}
impl<K, V> L1Map<K, V> {
    pub fn iter(&self) -> Iter<'_, K, V> {
        Iter(match self {
            Self::Tree(t) => Inner::Tree(t.iter()),
            Self::Ring(r) => Inner::Ring(r.iter()),
        })
    }
}
impl<K: Ord, V> L1Map<K, V> {
    pub fn get(&self, key: &K) -> Option<&V> {
        match self {
            Self::Tree(tree) => tree.get(key),
            Self::Ring(ring) => {
                let i = search(ring, key).ok()?;
                ring.get(i).map(|row| &row.1)
            }
        }
    }
}
#[inline(never)]
fn search<K: Ord, V>(ring: &VecDeque<(K, V)>, key: &K) -> Result<usize, usize> {
    ring.binary_search_by(|(k, _)| k.cmp(key))
}
#[inline(never)]
fn tree_next<'a, K, V>(i: &mut btree_map::Iter<'a, K, V>) -> Option<(&'a K, &'a V)> {
    i.next()
}
