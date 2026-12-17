//! Post-vote height inspection at #115 0x28b44b8. The caller discards
//! the temporary vector. This interface exposes the borrowed keys for audit.
use std::collections::{btree_map, vec_deque};
use std::iter::Take;

/// Layout of the uninterpreted value in an 80-byte height row.
pub type HeightWords = [u64; 9];

/// Use a fresh iterator over valid, ordered, unique height rows.
pub enum Heights<'a, V = HeightWords> {
    Tree(btree_map::Iter<'a, u64, V>),
    Flat(vec_deque::Iter<'a, (u64, V)>),
}

impl<'a, V> Iterator for Heights<'a, V> {
    type Item = &'a u64;

    #[inline(always)]
    fn next(&mut self) -> Option<Self::Item> {
        match self {
            Self::Tree(tree) => tree_next(tree).map(|(key, _)| key),
            Self::Flat(rows) => rows.next().map(|(key, _)| key),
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

/// 0x2376960 receives the iterator with its take budget already set.
#[inline(never)]
pub fn collect_keys<'a, V>(rows: Take<Heights<'a, V>>) -> Vec<&'a u64> {
    rows.collect()
}

/// The skip branch requires a nonnegative signed length and unsigned
/// doubled length below 2201. Together they exclude exactly 0..=1100.
pub fn inspection_prefix<'a, V>(rows: Heights<'a, V>) -> Option<Vec<&'a u64>> {
    (rows.size_hint().0 > 1100).then(|| collect_keys(rows.take(10)))
}
