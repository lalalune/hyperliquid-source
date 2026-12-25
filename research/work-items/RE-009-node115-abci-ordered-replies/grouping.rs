//! Consuming both storage forms preserves map order and moves the outcome vectors.
use super::{l1_map::L1Map, reply::Outcome};
use std::collections::{btree_map, vec_deque};

#[repr(C)]
pub struct Bundle(pub [u8; 32], pub Vec<Outcome>);

pub enum Ordered {
    Tree(btree_map::IntoIter<u64, Bundle>),
    Ring(vec_deque::IntoIter<(u64, Bundle)>),
}

impl Iterator for Ordered {
    type Item = (u64, Bundle);
    fn next(&mut self) -> Option<Self::Item> {
        match self {
            Ordered::Tree(t) => t.next(),
            Ordered::Ring(r) => r.next(),
        }
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        match self {
            Ordered::Tree(t) => t.size_hint(),
            Ordered::Ring(r) => r.size_hint(),
        }
    }
}

impl IntoIterator for L1Map<u64, Bundle> {
    type Item = (u64, Bundle);
    type IntoIter = Ordered;
    fn into_iter(self) -> Self::IntoIter {
        match self {
            L1Map::Small(r) => Ordered::Ring(r.into_iter()),
            L1Map::Large(t) => Ordered::Tree(t.into_iter()),
        }
    }
}
