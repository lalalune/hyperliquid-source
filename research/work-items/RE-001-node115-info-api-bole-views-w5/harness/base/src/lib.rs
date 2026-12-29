#![forbid(unsafe_code)]
#![allow(dead_code)]

use std::collections::{BTreeMap, VecDeque};
use std::hint::black_box;

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Address(pub [u8; 20]);

#[repr(C)]
pub struct Reserve {
    pub ltv_tag: u32,
    pub pad0: u32,
    pub ltv_val: u64,
    pub oracle_px: u64,
    pub mint_cap: u64,
    pub pad1: [u8; 0x20],
    pub total_borrowed_share: u64,
    pub pad2: [u8; 0x10],
    pub borrow_index: u64,
    pub total_supplied_share: u64,
    pub pad3: [u8; 0x10],
    pub supply_index: u64,
    pub pad4: [u8; 0x30],
}

const _: () = assert!(core::mem::size_of::<Reserve>() == 0xb0);
const _: () = assert!(core::mem::size_of::<(usize, Reserve)>() == 0xb8);

impl Reserve {
    #[inline(never)]
    pub fn borrow_rate(&self) -> f64 {
        black_box(self);
        black_box(0.05)
    }
}

pub enum SmallMap<K, V> {
    Small(VecDeque<(K, V)>),
    Large(BTreeMap<K, V>),
}

pub enum SmallMapIter<'a, K, V> {
    Small(std::collections::vec_deque::Iter<'a, (K, V)>),
    Large(std::collections::btree_map::Iter<'a, K, V>),
}

impl<'a, K, V> Iterator for SmallMapIter<'a, K, V> {
    type Item = (&'a K, &'a V);

    #[inline]
    fn next(&mut self) -> Option<(&'a K, &'a V)> {
        match self {
            SmallMapIter::Small(it) => it.next().map(|(k, v)| (k, v)),
            SmallMapIter::Large(it) => it.next(),
        }
    }
}

impl<K: Ord, V> SmallMap<K, V> {
    #[inline]
    pub fn get(&self, k: &K) -> Option<&V> {
        match self {
            SmallMap::Small(ring) => ring
                .binary_search_by(|(key, _)| key.cmp(k))
                .ok()
                .and_then(|i| ring.get(i))
                .map(|(_, v)| v),
            SmallMap::Large(tree) => tree.get(k),
        }
    }

    #[inline]
    pub fn iter(&self) -> SmallMapIter<'_, K, V> {
        match self {
            SmallMap::Small(ring) => SmallMapIter::Small(ring.iter()),
            SmallMap::Large(tree) => SmallMapIter::Large(tree.iter()),
        }
    }
}

#[repr(C)]
pub struct BolePool {
    pub pad0: [u8; 0x58],
    pub reserves: SmallMap<usize, Reserve>,
    pub reserve_factor: u64,
}

#[inline(never)]
pub fn keep_search<'a>(m: &'a SmallMap<usize, Reserve>, k: &usize) -> Option<&'a Reserve> {
    m.get(k)
}

#[inline(never)]
pub fn keep_get_mut<'a>(m: &'a mut BTreeMap<usize, Reserve>, k: &usize) -> Option<&'a mut Reserve> {
    m.get_mut(k)
}

#[inline(never)]
pub fn keep_insert(m: &mut BTreeMap<usize, Reserve>, k: usize, v: Reserve) -> Option<Reserve> {
    m.insert(k, v)
}

#[inline(never)]
pub fn keep_remove(m: &mut BTreeMap<usize, Reserve>, k: &usize) -> Option<Reserve> {
    m.remove(k)
}

#[inline(never)]
pub fn keep_btree_iter_next<'a>(
    it: &mut std::collections::btree_map::Iter<'a, usize, Reserve>,
) -> Option<(&'a usize, &'a Reserve)> {
    black_box(it.next())
}
