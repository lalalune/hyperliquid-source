#![forbid(unsafe_code)]
//! Ordered map kept as a ring of pairs while small and as a B-tree when large.
use std::collections::{btree_map, vec_deque, BTreeMap, VecDeque};

pub enum SmallMap<K, V> {
    Tree(BTreeMap<K, V>),
    Ring(VecDeque<(K, V)>),
}

enum Inner<'a, K, V> {
    Tree(btree_map::Iter<'a, K, V>),
    Ring(vec_deque::Iter<'a, (K, V)>),
}
pub struct Iter<'a, K, V>(Inner<'a, K, V>);

/// Stand-in for the direct call to `btree_map::Iter::next`, which the target
/// keeps out of line. The `black_box` hides that a fresh iterator is stepped.
#[inline(never)]
fn tree_next<'a, K, V>(it: &mut btree_map::Iter<'a, K, V>) -> Option<(&'a K, &'a V)> {
    std::hint::black_box(it).next()
}

impl<'a, K, V> Iterator for Iter<'a, K, V> {
    type Item = (&'a K, &'a V);
    fn next(&mut self) -> Option<Self::Item> {
        match &mut self.0 {
            Inner::Tree(it) => tree_next(it),
            Inner::Ring(it) => it.next().map(|(k, v)| (k, v)),
        }
    }
}

impl<K, V> SmallMap<K, V> {
    #[inline]
    pub fn iter(&self) -> Iter<'_, K, V> {
        Iter(match self {
            SmallMap::Tree(m) => Inner::Tree(m.iter()),
            SmallMap::Ring(d) => Inner::Ring(d.iter()),
        })
    }
    /// The entry with the smallest key.
    #[inline]
    pub fn first(&self) -> Option<(&K, &V)> {
        self.iter().next()
    }
}
