#![forbid(unsafe_code)]
//! Ordered map kept as a ring of pairs while small and as a B-tree when large.
use serde::{Serialize, Serializer};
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

impl<'a, K, V> Iterator for Iter<'a, K, V> {
    type Item = (&'a K, &'a V);
    fn next(&mut self) -> Option<Self::Item> {
        match &mut self.0 {
            Inner::Tree(it) => it.next(),
            Inner::Ring(it) => it.next().map(|(k, v)| (k, v)),
        }
    }
    fn size_hint(&self) -> (usize, Option<usize>) {
        match &self.0 {
            Inner::Tree(it) => it.size_hint(),
            Inner::Ring(it) => it.size_hint(),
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
}

impl<K: Serialize, V: Serialize> Serialize for SmallMap<K, V> {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_map(self.iter())
    }
}
