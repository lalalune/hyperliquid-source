//! Flat or tree storage, with the tree tag in the niche of the deque capacity.
use std::collections::{BTreeMap, VecDeque, btree_map, vec_deque};

pub enum Map<K, V> {
    Flat(VecDeque<(K, V)>),
    Tree(BTreeMap<K, V>),
}

impl<K, V> Map<K, V> {
    #[inline]
    pub fn iter_mut(&mut self) -> IterMut<'_, K, V> {
        match self {
            Map::Flat(rows) => IterMut::Flat(rows.iter_mut()),
            Map::Tree(tree) => IterMut::Tree(tree.iter_mut()),
        }
    }
}

pub enum IterMut<'a, K, V> {
    Flat(vec_deque::IterMut<'a, (K, V)>),
    Tree(btree_map::IterMut<'a, K, V>),
}

impl<'a, K, V> Iterator for IterMut<'a, K, V> {
    type Item = (&'a K, &'a mut V);
    #[inline(never)]
    fn next(&mut self) -> Option<(&'a K, &'a mut V)> {
        match self {
            IterMut::Flat(rows) => rows.next().map(|(key, value)| (&*key, value)),
            IterMut::Tree(rows) => rows.next(),
        }
    }
}
