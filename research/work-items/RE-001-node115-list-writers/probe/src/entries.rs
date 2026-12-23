use std::collections::{btree_map, vec_deque};

/// Entries of a map in either representation.
pub enum Iter<'a, K, V> {
    Ring(vec_deque::Iter<'a, (K, V)>),
    Tree(btree_map::Iter<'a, K, V>),
}

impl<'a, K, V> Iterator for Iter<'a, K, V> {
    type Item = (&'a K, &'a V);

    fn next(&mut self) -> Option<Self::Item> {
        match self {
            Self::Ring(rows) => rows.next().map(|(key, value)| (key, value)),
            Self::Tree(rows) => rows.next(),
        }
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        match self {
            Self::Ring(rows) => rows.size_hint(),
            Self::Tree(rows) => rows.size_hint(),
        }
    }
}
