// Adapted from RE-001-node115-nested-map-pretty/probe/src/lib.rs (MIT).
use serde::{Serialize, Serializer};
use std::collections::{btree_map, vec_deque};
pub struct Iter<'a, K, V> {
    entries: Entries<'a, K, V>,
}
enum Entries<'a, K, V> {
    Small(vec_deque::Iter<'a, (K, V)>),
    Large(btree_map::Iter<'a, K, V>),
}
impl<'a, K, V> Iterator for Entries<'a, K, V> {
    type Item = (&'a K, &'a V);
    fn next(&mut self) -> Option<Self::Item> {
        match self {
            Entries::Small(e) => e.next().map(|(k, v)| (k, v)),
            Entries::Large(e) => tree_next(e),
        }
    }
    fn size_hint(&self) -> (usize, Option<usize>) {
        match self {
            Entries::Small(e) => e.size_hint(),
            Entries::Large(e) => e.size_hint(),
        }
    }
}
impl<'a, K, V> Iterator for Iter<'a, K, V> {
    type Item = (&'a K, &'a V);
    fn next(&mut self) -> Option<Self::Item> {
        self.entries.next()
    }
    fn size_hint(&self) -> (usize, Option<usize>) {
        self.entries.size_hint()
    }
}
impl<K, V> L1Map<K, V> {
    pub fn len(&self) -> usize {
        match &self.store {
            Store::Small(e) => e.len(),
            Store::Large(e) => e.len(),
        }
    }
    pub fn iter(&self) -> Iter<'_, K, V> {
        Iter {
            entries: match &self.store {
                Store::Small(e) => Entries::Small(e.iter()),
                Store::Large(e) => Entries::Large(e.iter()),
            },
        }
    }
}
impl<K: PartialEq, V: PartialEq> PartialEq for L1Map<K, V> {
    #[inline(never)]
    fn eq(&self, other: &Self) -> bool {
        self.len() == other.len() && self.iter().eq(other.iter())
    }
}
impl<K: Serialize, V: Serialize> Serialize for L1Map<K, V> {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_seq(self.iter())
    }
}
#[inline(never)]
fn tree_next<'a, K, V>(t: &mut btree_map::Iter<'a, K, V>) -> Option<(&'a K, &'a V)> {
    t.next()
}
