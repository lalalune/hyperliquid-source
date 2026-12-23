extern crate alloc;
use alloc::collections::{btree_map, vec_deque};

/// Opaque key storage. Byte ordering is a caller premise.
pub type Key = [u8; 20];

/// Borrowed rows for the schedule sum. The tree assumes key order agrees
/// with native traversal. The ring starts at its logical front.
pub enum ExtraRows<'a> {
    Ring(vec_deque::Iter<'a, (Key, f64)>),
    Tree(btree_map::Iter<'a, Key, f64>),
}

impl<'a> Iterator for ExtraRows<'a> {
    type Item = (&'a Key, &'a f64);
    fn next(&mut self) -> Option<Self::Item> {
        match self {
            Self::Ring(rows) => rows.next().map(|(key, value)| (key, value)),
            Self::Tree(rows) => rows.next(),
        }
    }
}
