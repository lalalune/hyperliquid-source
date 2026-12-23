//! `L1Map` iteration and comparison, from RE-001-i3914-l1-map-eq-and-cmp-wave2 with the inlining left to the compiler.
use std::cmp::Ordering;
use std::collections::{BTreeMap, VecDeque, btree_map, vec_deque};

#[derive(Clone)]
pub enum L1Map<K, V> {
    Small(VecDeque<(K, V)>),
    Large(BTreeMap<K, V>),
}

pub struct Iter<'a, K, V> {
    entries: Entries<'a, K, V>,
}

enum Entries<'a, K, V> {
    Small(vec_deque::Iter<'a, (K, V)>),
    Large(btree_map::Iter<'a, K, V>),
}

#[inline(never)]
fn next_large<'a, K, V>(entries: &mut btree_map::Iter<'a, K, V>) -> Option<(&'a K, &'a V)> {
    entries.next()
}

impl<'a, K, V> Iterator for Entries<'a, K, V> {
    type Item = (&'a K, &'a V);

    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        match self {
            Entries::Small(e) => e.next().map(|(k, v)| (k, v)),
            Entries::Large(e) => next_large(e),
        }
    }
}

impl<'a, K, V> Iterator for Iter<'a, K, V> {
    type Item = (&'a K, &'a V);

    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        self.entries.next()
    }
}

impl<K, V> L1Map<K, V> {
    #[inline]
    pub fn len(&self) -> usize {
        match self {
            L1Map::Small(e) => e.len(),
            L1Map::Large(e) => e.len(),
        }
    }

    pub fn iter(&self) -> Iter<'_, K, V> {
        Iter {
            entries: match self {
                L1Map::Small(e) => Entries::Small(e.iter()),
                L1Map::Large(e) => Entries::Large(e.iter()),
            },
        }
    }
}

impl<K: PartialEq, V: PartialEq> PartialEq for L1Map<K, V> {
    fn eq(&self, other: &Self) -> bool {
        self.len() == other.len() && self.iter().eq(other.iter())
    }
}

impl<K: Eq, V: Eq> Eq for L1Map<K, V> {}

impl<K: Ord, V: Ord> PartialOrd for L1Map<K, V> {
    #[inline]
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.iter().cmp(other.iter()))
    }
}

impl<K: Ord, V: Ord> Ord for L1Map<K, V> {
    fn cmp(&self, other: &Self) -> Ordering {
        self.iter().cmp(other.iter())
    }
}

crate::filler!(filler);
crate::user!(user);
