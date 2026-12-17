// RE-010 #3924. Model of the derived PartialEq at 0x283c9b0 (74 B) for a struct of a String and an
// L1Map with 48-byte entries; it is reached only by a tail jump from the enum PartialEq at 0x293a3a0. The
// L1Map definition, its iterator and its out-of-line eq are copied from the foundation packet
// research/work-items/RE-001-i3914-l1-map-eq-and-cmp-wave2 (l1_map_eq_cmp.rs), which matches the 48-byte-entry
// L1Map eq at 0x2e3b250. Names and the key/value types are a model; only the field layout (String at +0,
// L1Map at +0x18), the comparison order and the two calls are evidenced by the node bytes.
#![allow(dead_code)]
use std::collections::{btree_map, vec_deque, BTreeMap, VecDeque};
use std::hint::black_box;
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
    #[inline(never)]
    fn eq(&self, other: &Self) -> bool {
        self.len() == other.len() && self.iter().eq(other.iter())
    }
}


#[derive(PartialEq)]
pub struct Named {
    pub name: String,
    pub map: L1Map<u64, [u64; 5]>,
}
#[inline(never)]
pub fn named_eq(a: &Named, b: &Named) -> bool { a == b }
fn main() {
    black_box(named_eq as *const ());
    black_box(<Named as PartialEq>::eq as *const ());
}
