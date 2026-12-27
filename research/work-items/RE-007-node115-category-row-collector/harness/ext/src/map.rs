//! Deque or tree storage with the tree tag in the niche of the deque capacity (L1Map).
use std::collections::{btree_map, vec_deque, BTreeMap, VecDeque};

pub enum L1Map<K, V> {
    Small(VecDeque<(K, V)>),
    Large(BTreeMap<K, V>),
}
pub enum Iter<'a, K, V> {
    Small(vec_deque::Iter<'a, (K, V)>),
    Large(btree_map::Iter<'a, K, V>),
}
impl<K, V> L1Map<K, V> {
    pub fn iter(&self) -> Iter<'_, K, V> {
        match self {
            L1Map::Small(rows) => Iter::Small(rows.iter()),
            L1Map::Large(tree) => Iter::Large(tree.iter()),
        }
    }
}
impl<'a, K, V> Iterator for Iter<'a, K, V> {
    type Item = (&'a K, &'a V);
    fn next(&mut self) -> Option<Self::Item> {
        match self {
            Iter::Small(rows) => rows.next().map(|(k, v)| (k, v)),
            Iter::Large(rows) => rows.next(),
        }
    }
    fn size_hint(&self) -> (usize, Option<usize>) {
        match self {
            Iter::Small(rows) => rows.size_hint(),
            Iter::Large(rows) => rows.size_hint(),
        }
    }
}
impl<K: Ord, V> FromIterator<(K, V)> for L1Map<K, V> {
    fn from_iter<I: IntoIterator<Item = (K, V)>>(iter: I) -> Self {
        let mut rows: Vec<(K, V)> = iter.into_iter().collect();
        rows.sort_by(|a, b| a.0.cmp(&b.0));
        rows.dedup_by(|a, b| a.0 == b.0);
        if rows.len() > 64 { L1Map::Large(rows.into_iter().collect()) } else { L1Map::Small(rows.into()) }
    }
}
