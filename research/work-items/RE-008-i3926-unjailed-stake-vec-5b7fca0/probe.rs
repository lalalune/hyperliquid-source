// SPDX-License-Identifier: MIT
//! Compile-only validator stake collector for node #115.
//! SmallMapIter and the search predicate are adapted from
//! RE-008-i3926-unjailed-stake-find-map/src/main.rs.
#[global_allocator]
static J: jem_abi::JemShim = jem_abi::JemShim;
use std::collections::{btree_map, vec_deque, BTreeSet};
pub enum SmallMapIter<'a, K, V> {
    BTree(btree_map::Iter<'a, K, V>),
    VecDeque(vec_deque::Iter<'a, (K, V)>),
}

impl<'a, K, V> SmallMapIter<'a, K, V> {
    #[inline(never)]
    fn next_slow(&mut self) -> Option<(&'a K, &'a V)> {
        match self {
            SmallMapIter::BTree(it) => it.next(),
            _ => None,
        }
    }
}

impl<'a, K, V> Iterator for SmallMapIter<'a, K, V> {
    type Item = (&'a K, &'a V);
    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        match self {
            SmallMapIter::VecDeque(it) => it.next().map(|(k, v)| (k, v)),
            _ => self.next_slow(),
        }
    }
}

type Addr = [u8; 20];
#[repr(C)]
pub struct Stakes<'a> {
    it: SmallMapIter<'a, Addr, u64>,
    set: &'a BTreeSet<Addr>,
}
const _: () = {
    assert!(std::mem::size_of::<(Addr, u64)>() == 32);
    assert!(std::mem::size_of::<Stakes<'static>>() == 80);
    assert!(std::mem::offset_of!(Stakes<'static>, set) == 72);
};
#[inline(never)]
#[no_mangle]
pub fn pull<'a>(
    it: &mut SmallMapIter<'a, Addr, u64>,
    set: &mut &'a BTreeSet<Addr>,
) -> Option<(Addr, u64)> {
    it.find_map(|(k, v)| {
        if set.contains(k) {
            None
        } else {
            Some((*k, *v))
        }
    })
}
impl Iterator for Stakes<'_> {
    type Item = (Addr, u64);
    #[inline(always)]
    fn next(&mut self) -> Option<Self::Item> {
        Some(pull(&mut self.it, &mut self.set)?)
    }
}
#[no_mangle]
pub fn collect_stakes(x: Stakes) -> Vec<(Addr, u64)> {
    x.collect()
}
// A second reserve user keeps both size and alignment parameters.
#[no_mangle]
pub fn extra(v: &mut Vec<u32>, n: usize) {
    v.reserve(n)
}

// Keep a separate collection of address references in this build.
#[no_mangle]
pub fn addresses(v: &[Addr]) -> Vec<&Addr> {
    v.iter().collect()
}
