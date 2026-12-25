//! The parts of the node's hybrid map that the total needs: a ring of rows or a tree.
//! Types follow `src/node115-base/src/l1_map.rs`; `Rows` and `next_row` are new here.
use std::collections::{btree_map, vec_deque, BTreeMap, VecDeque};

#[cfg_attr(not(test), allow(dead_code))]
pub enum L1Map<K, V> {
    Small(VecDeque<(K, V)>),
    Large(BTreeMap<K, V>),
}

enum Iter<'a, K, V> {
    Small(vec_deque::Iter<'a, (K, V)>),
    Large(btree_map::Iter<'a, K, V>),
}

/// The public iterator wraps the enum. Without the wrapper the compiled setup differs from the node's.
pub struct Rows<'a, K, V>(Iter<'a, K, V>);

/// Tree step, a separate function in the node (`0x37c4880`).
#[inline(never)]
pub fn next_row<'a, K, V>(rows: &mut btree_map::Iter<'a, K, V>) -> Option<(&'a K, &'a V)> {
    rows.next()
}

impl<'a, K, V> Iterator for Iter<'a, K, V> {
    type Item = (&'a K, &'a V);

    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        match self {
            Self::Small(rows) => rows.next().map(|(key, value)| (key, value)),
            Self::Large(rows) => next_row(rows),
        }
    }
}

impl<'a, K, V> Iterator for Rows<'a, K, V> {
    type Item = (&'a K, &'a V);

    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        self.0.next()
    }
}

impl<K, V> L1Map<K, V> {
    pub fn iter(&self) -> Rows<'_, K, V> {
        Rows(match self {
            Self::Small(rows) => Iter::Small(rows.iter()),
            Self::Large(rows) => Iter::Large(rows.iter()),
        })
    }
}
