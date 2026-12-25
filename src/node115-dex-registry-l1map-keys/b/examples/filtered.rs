// SPDX-License-Identifier: MIT
#![forbid(unsafe_code)]
use dex_registry_keys::{keys::Value176, l1map::L1Map};
use std::collections::{BTreeMap, VecDeque};
use std::hint::black_box;

#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

/// Keep keys whose value word at byte offset 72 is nonzero.
#[inline(never)]
pub fn nonzero_keys(m: &L1Map<u64, Value176>) -> Vec<u64> {
    match m {
        L1Map::Ring(r) => Entries::Ring(r.iter()),
        L1Map::Tree(t) => Entries::Tree(t.iter()),
    }
    .filter(|(_, v)| v.0[9] != 0)
    .map(|(k, _)| *k)
    .collect()
}

fn main() {
    let b = std::env::args().count();
    dex_registry_keys::exercise_all(&b.to_ne_bytes());
    let m = if b > 1 {
        L1Map::Ring(VecDeque::from([(1, Value176([b as u64; 22]))]))
    } else {
        L1Map::Tree(BTreeMap::new())
    };
    black_box(nonzero_keys(&m));
}
enum Entries<'a> {
    Ring(std::collections::vec_deque::Iter<'a, (u64, Value176)>),
    Tree(std::collections::btree_map::Iter<'a, u64, Value176>),
}

impl<'a> Iterator for Entries<'a> {
    type Item = (&'a u64, &'a Value176);
    fn next(&mut self) -> Option<Self::Item> {
        match self {
            Self::Ring(r) => r.next().map(|(k, v)| (k, v)),
            Self::Tree(t) => t.next(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn value(word: u64) -> Value176 {
        let mut v = Value176([u64::MAX; 22]);
        v.0[9] = word;
        v
    }

    #[test]
    fn empty_and_rejected() {
        assert!(nonzero_keys(&L1Map::Ring(VecDeque::new())).is_empty());
        assert!(nonzero_keys(&L1Map::Tree(BTreeMap::new())).is_empty());
        assert!(nonzero_keys(&L1Map::Tree(BTreeMap::from([(1, value(0))]))).is_empty());
    }

    #[test]
    fn split_ring_and_growth() {
        let mut rows = VecDeque::with_capacity(8);
        for k in 0..8 {
            rows.push_back((k, value(if k == 5 { 0 } else { 1 })));
        }
        for k in 0..4 {
            rows.pop_front();
            rows.push_back((k, value(if k == 1 { 0 } else { 1 << 63 })));
        }
        assert_eq!(rows.as_slices().1.len(), 4);
        let map = L1Map::Ring(rows);
        assert_eq!(nonzero_keys(&map), [4, 6, 7, 0, 2, 3]);
        assert_eq!(
            dex_registry_keys::keys::keys(&map),
            [4, 5, 6, 7, 0, 1, 2, 3]
        );
    }

    #[test]
    fn tree_first_hit_after_zeroes() {
        let rows = (0..40)
            .rev()
            .map(|k| (k, value(if k % 7 == 6 { u64::MAX } else { 0 })))
            .collect();
        assert_eq!(nonzero_keys(&L1Map::Tree(rows)), [6, 13, 20, 27, 34]);
    }
}
