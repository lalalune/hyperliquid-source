//! Sorted rows: a ring while small, a tree when large (the tag is the niche of the ring's capacity).
use std::collections::{BTreeMap, VecDeque, btree_map, vec_deque};

pub enum Map<K, V> {
    Ring(VecDeque<(K, V)>),
    Tree(BTreeMap<K, V>),
}
impl<K, V> Default for Map<K, V> {
    fn default() -> Self {
        Self::Ring(VecDeque::new())
    }
}

pub enum Rows<'a, K, V> {
    Ring(vec_deque::Iter<'a, (K, V)>),
    Tree(btree_map::Iter<'a, K, V>),
}
impl<'a, K, V> Iterator for Rows<'a, K, V> {
    type Item = (&'a K, &'a V);
    fn next(&mut self) -> Option<Self::Item> {
        match self {
            Self::Ring(rows) => rows.next().map(|(key, value)| (key, value)),
            Self::Tree(rows) => rows.next(),
        }
    }
}
/// Iterator of the map around the choice of the storage.
pub struct Iter<'a, K, V>(Rows<'a, K, V>);
impl<'a, K, V> Iterator for Iter<'a, K, V> {
    type Item = (&'a K, &'a V);
    fn next(&mut self) -> Option<Self::Item> {
        self.0.next()
    }
}

impl<K, V> Map<K, V> {
    pub fn iter(&self) -> Iter<'_, K, V> {
        Iter(match self {
            Self::Ring(rows) => Rows::Ring(rows.iter()),
            Self::Tree(rows) => Rows::Tree(rows.iter()),
        })
    }
}
