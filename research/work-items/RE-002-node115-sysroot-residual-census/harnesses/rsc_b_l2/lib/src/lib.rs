#![forbid(unsafe_code)]
#![allow(dead_code)]
//! std-only BTreeMap drop glue and Iter::next over primitive-array keys/values, one instantiation per
//! node #115 LeafNode layout solved from same-skeleton residual FDEs (partition B).
use core::hint::black_box;
use std::collections::{btree_map, BTreeMap};

#[inline(never)]
pub fn lay<K: Copy + Ord + 'static, V: Copy + 'static>() {
    black_box(core::ptr::drop_in_place::<BTreeMap<K, V>> as unsafe fn(*mut BTreeMap<K, V>));
    black_box(<btree_map::Iter<'static, K, V> as Iterator>::next as fn(&mut btree_map::Iter<'static, K, V>) -> Option<(&'static K, &'static V)>);
    black_box(<btree_map::Iter<'static, K, V> as DoubleEndedIterator>::next_back as fn(&mut btree_map::Iter<'static, K, V>) -> Option<(&'static K, &'static V)>);
    black_box(<btree_map::IterMut<'static, K, V> as Iterator>::next as fn(&mut btree_map::IterMut<'static, K, V>) -> Option<(&'static K, &'static mut V)>);
    black_box(<btree_map::Keys<'static, K, V> as Iterator>::next as fn(&mut btree_map::Keys<'static, K, V>) -> Option<&'static K>);
    black_box(<btree_map::Values<'static, K, V> as Iterator>::next as fn(&mut btree_map::Values<'static, K, V>) -> Option<&'static V>);
    black_box(<btree_map::Range<'static, K, V> as Iterator>::next as fn(&mut btree_map::Range<'static, K, V>) -> Option<(&'static K, &'static V)>);
}
#[inline(never)]
pub fn ctx_dm<K: Copy + Ord + 'static, V: Copy + 'static>() {
    black_box(core::ptr::drop_in_place::<BTreeMap<K, V>> as unsafe fn(*mut BTreeMap<K, V>));
}
#[inline(never)]
pub fn ctx_iter<K: Copy + Ord + 'static, V: Copy + 'static>() {
    black_box(<btree_map::Iter<'static, K, V> as Iterator>::next as fn(&mut btree_map::Iter<'static, K, V>) -> Option<(&'static K, &'static V)>);
}
#[inline(never)]
pub fn run_all(_n: usize) {
    lay::<[u32; 5], [u64; 4]>();
    ctx_iter::<(([u32; 5],),), [u64; 4]>();
    lay::<[u64; 1], [u64; 3]>();
    ctx_iter::<(([u64; 1],),), [u64; 3]>();
    lay::<[u32; 5], [u64; 9]>();
    ctx_iter::<(([u32; 5],),), [u64; 9]>();
    lay::<[u32; 17], [u64; 3]>();
    ctx_iter::<(([u32; 17],),), [u64; 3]>();
    lay::<[u32; 5], [u64; 10]>();
    ctx_iter::<(([u32; 5],),), [u64; 10]>();
    lay::<[u32; 5], [u64; 5]>();
    ctx_iter::<(([u32; 5],),), [u64; 5]>();
    lay::<[u32; 9], [u64; 3]>();
    ctx_iter::<(([u32; 9],),), [u64; 3]>();
    lay::<[u32; 1], [u32; 13]>();
    ctx_iter::<(([u32; 1],),), [u32; 13]>();
    lay::<[u32; 3], [u32; 11]>();
    ctx_iter::<(([u32; 3],),), [u32; 11]>();
    lay::<[u32; 5], [u32; 9]>();
    ctx_iter::<(([u32; 5],),), [u32; 9]>();
    lay::<[u32; 7], [u32; 7]>();
    ctx_iter::<(([u32; 7],),), [u32; 7]>();
    lay::<[u32; 9], [u32; 5]>();
    ctx_iter::<(([u32; 9],),), [u32; 5]>();
    lay::<[u32; 11], [u32; 3]>();
    ctx_iter::<(([u32; 11],),), [u32; 3]>();
    lay::<[u32; 13], [u32; 1]>();
    ctx_iter::<(([u32; 13],),), [u32; 1]>();
    lay::<[u64; 7], [u16; 0]>();
    ctx_iter::<(([u64; 7],),), [u16; 0]>();
    lay::<[u64; 7], [u64; 0]>();
    ctx_iter::<(([u64; 7],),), [u64; 0]>();
    lay::<[u64; 0], [u64; 7]>();
    ctx_iter::<(([u64; 0],),), [u64; 7]>();
    lay::<[u32; 1], [u32; 5]>();
    ctx_iter::<(([u32; 1],),), [u32; 5]>();
    lay::<[u32; 3], [u32; 3]>();
    ctx_iter::<(([u32; 3],),), [u32; 3]>();
    lay::<[u32; 5], [u32; 1]>();
    ctx_iter::<(([u32; 5],),), [u32; 1]>();
    lay::<[u64; 3], [u16; 0]>();
    ctx_iter::<(([u64; 3],),), [u16; 0]>();
    lay::<[u64; 3], [u64; 0]>();
    ctx_iter::<(([u64; 3],),), [u64; 0]>();
    lay::<[u64; 0], [u64; 3]>();
    ctx_iter::<(([u64; 0],),), [u64; 3]>();
    lay::<[u32; 1], [u32; 9]>();
    ctx_iter::<(([u32; 1],),), [u32; 9]>();
    lay::<[u32; 3], [u32; 7]>();
    ctx_iter::<(([u32; 3],),), [u32; 7]>();
    lay::<[u32; 5], [u32; 5]>();
    ctx_iter::<(([u32; 5],),), [u32; 5]>();
    lay::<[u32; 7], [u32; 3]>();
    ctx_iter::<(([u32; 7],),), [u32; 3]>();
    lay::<[u32; 9], [u32; 1]>();
    ctx_iter::<(([u32; 9],),), [u32; 1]>();
    lay::<[u64; 5], [u16; 0]>();
    ctx_iter::<(([u64; 5],),), [u16; 0]>();
    lay::<[u64; 5], [u64; 0]>();
    ctx_iter::<(([u64; 5],),), [u64; 0]>();
    lay::<[u64; 0], [u64; 5]>();
    ctx_iter::<(([u64; 0],),), [u64; 5]>();
    ctx_dm::<([u32; 5],), [u64; 2]>();
    ctx_dm::<([u32; 1],), [u64; 2]>();
    ctx_dm::<([u64; 5],), [u64; 8]>();
    ctx_dm::<([u64; 1],), [u64; 12]>();
    ctx_dm::<([u32; 5],), [u64; 4]>();
    ctx_dm::<([u64; 1],), [u64; 8]>();
    ctx_dm::<([u32; 3],), [u128; 2]>();
    ctx_dm::<([u64; 1],), [u64; 10]>();
    ctx_dm::<([u32; 1],), [u32; 19]>();
    ctx_dm::<([u64; 1],), [u64; 9]>();
    ctx_dm::<([u32; 3],), [u32; 17]>();
    ctx_dm::<([u32; 5],), [u32; 15]>();
    ctx_dm::<([u64; 3],), [u64; 7]>();
    ctx_dm::<([u32; 7],), [u32; 13]>();
    ctx_dm::<([u32; 9],), [u32; 11]>();
    ctx_dm::<([u64; 5],), [u64; 5]>();
    ctx_dm::<([u32; 11],), [u32; 9]>();
    ctx_dm::<([u32; 13],), [u32; 7]>();
    ctx_dm::<([u64; 7],), [u64; 3]>();
    ctx_dm::<([u32; 15],), [u32; 5]>();
    ctx_dm::<([u32; 17],), [u32; 3]>();
    ctx_dm::<([u64; 9],), [u64; 1]>();
    ctx_dm::<([u32; 19],), [u32; 1]>();
    ctx_dm::<([u32; 5],), [u64; 6]>();
    ctx_dm::<([u64; 1],), [u64; 4]>();
    ctx_dm::<([u32; 1],), [u32; 11]>();
    ctx_dm::<([u64; 1],), [u64; 5]>();
    ctx_dm::<([u32; 3],), [u32; 9]>();
    ctx_dm::<([u32; 5],), [u32; 7]>();
    ctx_dm::<([u64; 3],), [u64; 3]>();
    ctx_dm::<([u32; 7],), [u32; 5]>();
    ctx_dm::<([u32; 9],), [u32; 3]>();
    ctx_dm::<([u64; 5],), [u64; 1]>();
    ctx_dm::<([u32; 11],), [u32; 1]>();
    ctx_dm::<([u32; 5],), [u64; 10]>();
    ctx_dm::<([u64; 7],), [u64; 2]>();
}
