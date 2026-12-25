// SPDX-License-Identifier: MIT
//! Clean-room Rust 1.95.0 reconstruction harness for two uncovered collection-iterator
//! `SpecFromIterNested::from_iter` FDEs in Linux x86-64 hl-node #115:
//!   1. 0x5b8daf0..0x5b8dcee (510 B, component: node-runtime):
//!      `L1Map<[u8; 20], [u8; 4]>::iter().map(|(_, v)| *v).collect::<Vec<[u8; 4]>>()`
//!   2. 0x5b76970..0x5b76b26 (438 B, component: foundation):
//!      `slice.iter().filter_map(|x| x.field.map(TwoVar::A)).collect::<Vec<TwoVar>>()`
#![forbid(unsafe_code)]

use std::collections::{BTreeMap, VecDeque, btree_map, vec_deque};
use std::hint::black_box;

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

pub enum L1Map<K, V> {
    Large(BTreeMap<K, V>),
    Small(VecDeque<(K, V)>),
}

enum L1MapIterInner<'a, K, V> {
    Small(vec_deque::Iter<'a, (K, V)>),
    Large(btree_map::Iter<'a, K, V>),
}

pub struct L1MapIter<'a, K, V>(L1MapIterInner<'a, K, V>);

#[inline(never)]
fn large_next<'a, K, V>(it: &mut btree_map::Iter<'a, K, V>) -> Option<(&'a K, &'a V)> {
    it.next()
}

impl<'a, K, V> Iterator for L1MapIter<'a, K, V> {
    type Item = (&'a K, &'a V);

    fn next(&mut self) -> Option<Self::Item> {
        match &mut self.0 {
            L1MapIterInner::Large(it) => large_next(it),
            L1MapIterInner::Small(it) => it.next().map(|(k, v)| (k, v)),
        }
    }
}

#[inline(never)]
pub fn target_5b8daf0<'a>(m: &'a L1Map<[u8; 20], [u8; 4]>) -> Vec<[u8; 4]> {
    let it = match m {
        L1Map::Large(bm) => L1MapIter(L1MapIterInner::Large(bm.iter())),
        L1Map::Small(dq) => L1MapIter(L1MapIterInner::Small(dq.iter())),
    };
    it.map(|(_, v)| *v).collect()
}

#[derive(Debug, PartialEq, Eq)]
pub struct Opaque(pub u64);

#[repr(C)]
pub struct BigItem<'a> {
    pub head: [u64; 10],
    pub field: Option<&'a Opaque>,
    pub tail: [u64; (0x510 - 0x58) / 8],
}

#[derive(Debug, PartialEq, Eq)]
pub enum TwoVar<'a> {
    A(&'a Opaque),
    B(u64),
}

#[inline(never)]
pub fn target_5b76970<'a>(xs: &'a [BigItem<'a>]) -> Vec<TwoVar<'a>> {
    xs.iter().filter_map(|x| x.field.map(TwoVar::A)).collect()
}

fn main() {
    black_box((
        target_5b8daf0 as *const (),
        target_5b76970 as *const (),
    ));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn l1map_small_and_large_collect_values() {
        let mut dq = VecDeque::new();
        dq.push_back(([1u8; 20], [10, 20, 30, 40]));
        dq.push_back(([2u8; 20], [1, 2, 3, 4]));
        let small = L1Map::Small(dq);
        assert_eq!(target_5b8daf0(&small), vec![[10, 20, 30, 40], [1, 2, 3, 4]]);

        let mut bm = BTreeMap::new();
        bm.insert([3u8; 20], [7, 8, 9, 10]);
        bm.insert([1u8; 20], [4, 5, 6, 7]);
        let large = L1Map::Large(bm);
        assert_eq!(target_5b8daf0(&large), vec![[4, 5, 6, 7], [7, 8, 9, 10]]);
    }

    #[test]
    fn l1map_empty_collects_empty_vec() {
        let empty_small: L1Map<[u8; 20], [u8; 4]> = L1Map::Small(VecDeque::new());
        let empty_large: L1Map<[u8; 20], [u8; 4]> = L1Map::Large(BTreeMap::new());
        assert!(target_5b8daf0(&empty_small).is_empty());
        assert!(target_5b8daf0(&empty_large).is_empty());
    }

    #[test]
    fn big_item_slice_filter_map_collects_present_refs() {
        assert_eq!(std::mem::size_of::<BigItem<'_>>(), 0x510);
        let a = Opaque(42);
        let b = Opaque(99);
        let items = [
            BigItem { head: [0; 10], field: Some(&a), tail: [0; (0x510 - 0x58) / 8] },
            BigItem { head: [1; 10], field: None, tail: [0; (0x510 - 0x58) / 8] },
            BigItem { head: [2; 10], field: Some(&b), tail: [0; (0x510 - 0x58) / 8] },
        ];
        assert_eq!(target_5b76970(&items), vec![TwoVar::A(&a), TwoVar::A(&b)]);
        assert!(target_5b76970(&[]).is_empty());
    }
}
