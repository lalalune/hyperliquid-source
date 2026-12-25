//! Flat or tree storage, with the tree tag in the niche of the deque capacity.
use std::collections::{BTreeMap, VecDeque, btree_map, vec_deque};

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Address(pub [u8; 20]);

pub enum Map<K, V> {
    Flat(VecDeque<(K, V)>),
    Tree(BTreeMap<K, V>),
}
impl<K: Ord, V> Map<K, V> {
    pub fn get(&self, key: &K) -> Option<&V> {
        match self {
            Map::Flat(rows) => {
                let at = rows.binary_search_by(|(known, _)| known.cmp(key)).ok()?;
                rows.get(at).map(|(_, value)| value)
            }
            Map::Tree(tree) => tree.get(key),
        }
    }
}
impl<K, V> Map<K, V> {
    #[inline(always)]
    pub fn iter(&self) -> Iter<'_, K, V> {
        match self {
            Map::Flat(rows) => Iter::Flat(rows.iter()),
            Map::Tree(tree) => Iter::Tree(tree.iter()),
        }
    }
}

pub enum Iter<'a, K, V> {
    Flat(vec_deque::Iter<'a, (K, V)>),
    Tree(btree_map::Iter<'a, K, V>),
}
impl<'a, K, V> Iterator for Iter<'a, K, V> {
    type Item = (&'a K, &'a V);
    #[inline]
    fn next(&mut self) -> Option<(&'a K, &'a V)> {
        match self {
            Iter::Flat(rows) => rows.next().map(|(key, value)| (key, value)),
            Iter::Tree(rows) => rows.next(),
        }
    }
}
