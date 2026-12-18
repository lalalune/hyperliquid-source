//! MIT: adapted from src/node115-digest-vote-admission/history.rs.
//! Row iteration remains separate from key projection to preserve compiler shape.
use std::collections::{btree_map, vec_deque};

/// Layout of the uninterpreted value in an 80-byte height row.
pub type HeightWords = [u64; 9];

/// Use a fresh iterator over valid, ordered, unique height rows.
pub enum Heights<'a, V = HeightWords> {
    Tree(btree_map::Iter<'a, u64, V>),
    Flat(vec_deque::Iter<'a, (u64, V)>),
}

impl<'a, V> Iterator for Heights<'a, V> {
    type Item = (&'a u64, &'a V);

    fn next(&mut self) -> Option<Self::Item> {
        match self {
            Self::Tree(tree) => tree_next(tree),
            Self::Flat(rows) => rows.next().map(|(key,value)| (key,value)),
        }
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        match self {
            Self::Tree(tree) => tree.size_hint(),
            Self::Flat(rows) => rows.size_hint(),
        }
    }
}

#[inline(never)]
fn tree_next<'a, V>(tree: &mut btree_map::Iter<'a, u64, V>) -> Option<(&'a u64, &'a V)> {
    tree.next()
}
