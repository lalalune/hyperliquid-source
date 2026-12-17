#![forbid(unsafe_code)]
#![allow(dead_code)]
//! std-only nested BTreeMap drop glue, Iter::next layouts and a stand-in fieldless-enum key for
//! BTreeMap::from_iter (bulk_push), solved from residual node #115 FDEs (partition B).
use core::hint::black_box;
use std::collections::{btree_map, BTreeMap};

pub mod standin {
    //! Pure layout stand-ins: derive-only types with no hand-written impls.
    #[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
    pub enum E12 { A0, A1, A2, A3, A4, A5, A6, A7, A8, A9, A10, A11 }
}

#[inline(never)]
pub fn ctx_dmn<K: Ord + 'static, V: 'static>() {
    black_box(core::ptr::drop_in_place::<BTreeMap<K, V>> as unsafe fn(*mut BTreeMap<K, V>));
}
#[inline(never)]
pub fn ctx_iter<K: Copy + Ord + 'static, V: Copy + 'static>() {
    black_box(<btree_map::Iter<'static, K, V> as Iterator>::next as fn(&mut btree_map::Iter<'static, K, V>) -> Option<(&'static K, &'static V)>);
}
#[inline(never)]
pub fn collect<K: Ord + 'static, V: 'static>() {
    black_box(<BTreeMap<K, V> as FromIterator<(K, V)>>::from_iter::<Vec<(K, V)>> as fn(Vec<(K, V)>) -> BTreeMap<K, V>);
}
#[inline(never)]
pub fn run_all(_n: usize) {
    ctx_iter::<[u32; 5], [u32; 3]>();
    ctx_iter::<[u8; 20], [u32; 3]>();
    collect::<standin::E12, (u64, u64, u64)>();
    collect::<standin::E12, [u64; 3]>();
    ctx_dmn::<[u8; 1], BTreeMap<[u8; 6], [u8; 36]>>();
    ctx_dmn::<[u8; 1], BTreeMap<[u8; 9], [u8; 36]>>();
    ctx_dmn::<[u8; 1], BTreeMap<[u8; 18], [u8; 36]>>();
    ctx_dmn::<[u8; 1], BTreeMap<[u8; 20], [u128; 1]>>();
    ctx_dmn::<[u8; 17], BTreeMap<[u8; 6], [u8; 36]>>();
    ctx_dmn::<[u8; 17], BTreeMap<[u8; 9], [u8; 36]>>();
    ctx_dmn::<[u8; 17], BTreeMap<[u8; 18], [u8; 36]>>();
    ctx_dmn::<[u8; 17], BTreeMap<[u8; 20], [u128; 1]>>();
    ctx_dmn::<[u128; 0], BTreeMap<[u8; 6], [u8; 36]>>();
    ctx_dmn::<[u128; 0], BTreeMap<[u8; 9], [u8; 36]>>();
    ctx_dmn::<[u128; 0], BTreeMap<[u8; 18], [u8; 36]>>();
    ctx_dmn::<[u128; 0], BTreeMap<[u8; 20], [u128; 1]>>();
    ctx_dmn::<[u8; 1], BTreeMap<[u8; 0], [u8; 32]>>();
    ctx_dmn::<[u8; 1], BTreeMap<[u8; 2], [u128; 2]>>();
    ctx_dmn::<[u8; 1], BTreeMap<[u8; 4], [u8; 28]>>();
    ctx_dmn::<[u8; 1], BTreeMap<[u8; 14], [u128; 2]>>();
    ctx_dmn::<[u8; 17], BTreeMap<[u8; 0], [u8; 32]>>();
    ctx_dmn::<[u8; 17], BTreeMap<[u8; 2], [u128; 2]>>();
    ctx_dmn::<[u8; 17], BTreeMap<[u8; 4], [u8; 28]>>();
    ctx_dmn::<[u8; 17], BTreeMap<[u8; 14], [u128; 2]>>();
    ctx_dmn::<[u128; 0], BTreeMap<[u8; 0], [u8; 32]>>();
    ctx_dmn::<[u128; 0], BTreeMap<[u8; 2], [u128; 2]>>();
    ctx_dmn::<[u128; 0], BTreeMap<[u8; 4], [u8; 28]>>();
    ctx_dmn::<[u128; 0], BTreeMap<[u8; 14], [u128; 2]>>();
    ctx_dmn::<[u8; 28], BTreeMap<[u8; 4], [u16; 54]>>();
    ctx_dmn::<[u8; 20], BTreeMap<[u8; 0], [u8; 4]>>();
    ctx_dmn::<[u8; 20], BTreeMap<[u8; 4], [u8; 57]>>();
    ctx_dmn::<[u8; 1], BTreeMap<[u8; 0], [u8; 20]>>();
    ctx_dmn::<[u8; 1], BTreeMap<[u8; 20], [u8; 22]>>();
    ctx_dmn::<[u8; 1], BTreeMap<[u8; 20], [u8; 34]>>();
    ctx_dmn::<[u8; 1], BTreeMap<[u8; 20], [u8; 47]>>();
    ctx_dmn::<[u8; 21], BTreeMap<[u8; 0], [u8; 20]>>();
    ctx_dmn::<[u8; 21], BTreeMap<[u8; 20], [u8; 22]>>();
    ctx_dmn::<[u8; 21], BTreeMap<[u8; 20], [u8; 34]>>();
    ctx_dmn::<[u8; 21], BTreeMap<[u8; 20], [u8; 47]>>();
    ctx_dmn::<[u128; 0], BTreeMap<[u8; 0], [u8; 20]>>();
    ctx_dmn::<[u128; 0], BTreeMap<[u8; 20], [u8; 22]>>();
    ctx_dmn::<[u128; 0], BTreeMap<[u8; 20], [u8; 34]>>();
    ctx_dmn::<[u128; 0], BTreeMap<[u8; 20], [u8; 47]>>();
    ctx_dmn::<[u32; 55], BTreeMap<[u8; 0], [u16; 46]>>();
    ctx_dmn::<[u8; 28], BTreeMap<[u8; 0], [u8; 20]>>();
    ctx_dmn::<[u8; 28], BTreeMap<[u8; 20], [u8; 22]>>();
    ctx_dmn::<[u8; 28], BTreeMap<[u8; 20], [u8; 34]>>();
    ctx_dmn::<[u8; 28], BTreeMap<[u8; 20], [u8; 47]>>();
    ctx_dmn::<[u8; 28], BTreeMap<[u8; 4], [u8; 12]>>();
    ctx_dmn::<[u8; 8], BTreeMap<[u8; 0], [u8; 20]>>();
    ctx_dmn::<[u8; 8], BTreeMap<[u8; 20], [u8; 22]>>();
    ctx_dmn::<[u8; 8], BTreeMap<[u8; 20], [u8; 34]>>();
    ctx_dmn::<[u8; 8], BTreeMap<[u8; 20], [u8; 47]>>();
    ctx_dmn::<[u8; 28], BTreeMap<[u8; 4], [u16; 46]>>();
    ctx_dmn::<[u8; 52], BTreeMap<[u8; 0], [u8; 40]>>();
    ctx_dmn::<[u8; 52], BTreeMap<[u8; 5], [u8; 40]>>();
    ctx_dmn::<[u8; 52], BTreeMap<[u8; 8], [u8; 32]>>();
    ctx_dmn::<[u8; 52], BTreeMap<[u8; 17], [u8; 40]>>();
    ctx_dmn::<[u8; 28], BTreeMap<[u8; 0], [u8; 28]>>();
    ctx_dmn::<[u8; 28], BTreeMap<[u8; 17], [u8; 28]>>();
    ctx_dmn::<[u8; 28], BTreeMap<[u8; 28], [u8; 29]>>();
    ctx_dmn::<[u8; 28], BTreeMap<[u8; 28], [u8; 45]>>();
    ctx_dmn::<[u8; 28], BTreeMap<[u8; 10], [u8; 28]>>();
    ctx_dmn::<[u8; 28], BTreeMap<[u8; 28], [u8; 46]>>();
    ctx_dmn::<[u32; 55], BTreeMap<[u8; 44], [u8; 48]>>();
    ctx_dmn::<[u8; 20], BTreeMap<[u8; 0], [u8; 8]>>();
    ctx_dmn::<[u8; 20], BTreeMap<[u8; 5], [u8; 8]>>();
    ctx_dmn::<[u8; 20], BTreeMap<[u8; 8], [u8; 34]>>();
    ctx_dmn::<[u8; 20], BTreeMap<[u8; 8], [u8; 46]>>();
    ctx_dmn::<[u8; 8], BTreeMap<[u8; 0], [u8; 8]>>();
    ctx_dmn::<[u8; 8], BTreeMap<[u8; 5], [u8; 8]>>();
    ctx_dmn::<[u8; 8], BTreeMap<[u8; 8], [u8; 34]>>();
    ctx_dmn::<[u8; 8], BTreeMap<[u8; 8], [u8; 46]>>();
    ctx_dmn::<[u8; 20], BTreeMap<[u8; 0], [u8; 16]>>();
    ctx_dmn::<[u8; 20], BTreeMap<[u8; 4], [u8; 12]>>();
    ctx_dmn::<[u8; 20], BTreeMap<[u8; 10], [u8; 16]>>();
    ctx_dmn::<[u8; 20], BTreeMap<[u8; 16], [u8; 19]>>();
    ctx_dmn::<[u16; 44], BTreeMap<[u8; 0], [u16; 46]>>();
    ctx_dmn::<[u16; 44], BTreeMap<[u8; 10], [u16; 46]>>();
    ctx_dmn::<[u16; 44], BTreeMap<[u8; 27], [u16; 46]>>();
    ctx_dmn::<[u16; 44], BTreeMap<[u8; 43], [u16; 46]>>();
    ctx_dmn::<[u16; 36], BTreeMap<[u8; 0], [u16; 46]>>();
    ctx_dmn::<[u16; 36], BTreeMap<[u8; 0], [u16; 52]>>();
    ctx_dmn::<[u16; 36], BTreeMap<[u8; 11], [u16; 46]>>();
    ctx_dmn::<[u16; 36], BTreeMap<[u8; 12], [u16; 40]>>();
    ctx_dmn::<[u8; 8], BTreeMap<[u8; 6], [u8; 20]>>();
    ctx_dmn::<[u8; 8], BTreeMap<[u8; 15], [u8; 20]>>();
    ctx_dmn::<[u8; 36], BTreeMap<[u8; 0], [u8; 44]>>();
    ctx_dmn::<[u8; 36], BTreeMap<[u8; 1], [u8; 44]>>();
    ctx_dmn::<[u8; 36], BTreeMap<[u8; 13], [u8; 44]>>();
    ctx_dmn::<[u8; 36], BTreeMap<[u8; 29], [u8; 44]>>();
    ctx_dmn::<[u8; 28], BTreeMap<[u8; 0], [u8; 44]>>();
    ctx_dmn::<[u8; 28], BTreeMap<[u8; 1], [u8; 44]>>();
    ctx_dmn::<[u8; 28], BTreeMap<[u8; 13], [u8; 44]>>();
    ctx_dmn::<[u8; 28], BTreeMap<[u8; 29], [u8; 44]>>();
    ctx_dmn::<[u8; 52], BTreeMap<[u8; 1], [u8; 40]>>();
    ctx_dmn::<[u8; 52], BTreeMap<[u8; 8], [u128; 2]>>();
    ctx_dmn::<[u8; 36], BTreeMap<[u8; 30], [u8; 44]>>();
    ctx_dmn::<[u8; 40], BTreeMap<[u8; 0], [u8; 0]>>();
    ctx_dmn::<[u8; 40], BTreeMap<[u8; 0], [u8; 9]>>();
    ctx_dmn::<[u8; 40], BTreeMap<[u8; 0], [u8; 23]>>();
    ctx_dmn::<[u8; 40], BTreeMap<[u8; 0], [u8; 32]>>();
    ctx_dmn::<[u16; 36], BTreeMap<[u8; 0], [u8; 20]>>();
    ctx_dmn::<[u16; 36], BTreeMap<[u8; 0], [u8; 32]>>();
    ctx_dmn::<[u16; 36], BTreeMap<[u8; 3], [u8; 20]>>();
    ctx_dmn::<[u16; 36], BTreeMap<[u8; 4], [u8; 28]>>();
    ctx_dmn::<[u8; 40], BTreeMap<[u8; 0], [u16; 36]>>();
    ctx_dmn::<[u8; 40], BTreeMap<[u8; 0], [u16; 52]>>();
    ctx_dmn::<[u8; 40], BTreeMap<[u8; 1], [u16; 36]>>();
    ctx_dmn::<[u8; 40], BTreeMap<[u8; 8], [u8; 64]>>();
    ctx_dmn::<[u16; 36], BTreeMap<[u8; 0], [u8; 0]>>();
    ctx_dmn::<[u16; 36], BTreeMap<[u8; 0], [u8; 9]>>();
    ctx_dmn::<[u16; 36], BTreeMap<[u8; 0], [u8; 23]>>();
    ctx_dmn::<[u8; 28], BTreeMap<[u8; 6], [u8; 20]>>();
    ctx_dmn::<[u8; 28], BTreeMap<[u8; 15], [u8; 20]>>();
    ctx_dmn::<[u16; 38], BTreeMap<[u8; 4], [u8; 28]>>();
    ctx_dmn::<[u16; 36], BTreeMap<[u8; 0], [u16; 36]>>();
    ctx_dmn::<[u16; 36], BTreeMap<[u8; 1], [u16; 36]>>();
    ctx_dmn::<[u16; 36], BTreeMap<[u8; 8], [u8; 64]>>();
    ctx_dmn::<[u8; 44], BTreeMap<[u8; 0], [u8; 40]>>();
    ctx_dmn::<[u8; 44], BTreeMap<[u8; 8], [u8; 32]>>();
    ctx_dmn::<[u8; 44], BTreeMap<[u8; 11], [u8; 40]>>();
    ctx_dmn::<[u8; 44], BTreeMap<[u8; 27], [u8; 40]>>();
    ctx_dmn::<[u8; 28], BTreeMap<[u8; 30], [u8; 44]>>();
    ctx_dmn::<[u8; 40], BTreeMap<[u8; 0], [u8; 20]>>();
    ctx_dmn::<[u8; 40], BTreeMap<[u8; 18], [u8; 20]>>();
    ctx_dmn::<[u8; 40], BTreeMap<[u8; 20], [u16; 35]>>();
    ctx_dmn::<[u8; 40], BTreeMap<[u8; 20], [u16; 41]>>();
    ctx_dmn::<[u8; 1], BTreeMap<[u8; 6], [u8; 20]>>();
    ctx_dmn::<[u8; 1], BTreeMap<[u8; 15], [u8; 20]>>();
    ctx_dmn::<[u8; 21], BTreeMap<[u8; 6], [u8; 20]>>();
    ctx_dmn::<[u8; 21], BTreeMap<[u8; 15], [u8; 20]>>();
    ctx_dmn::<[u128; 0], BTreeMap<[u8; 6], [u8; 20]>>();
    ctx_dmn::<[u128; 0], BTreeMap<[u8; 15], [u8; 20]>>();
    ctx_dmn::<[u8; 32], BTreeMap<[u8; 4], [u8; 28]>>();
    ctx_dmn::<[u128; 2], BTreeMap<[u8; 4], [u8; 28]>>();
}
