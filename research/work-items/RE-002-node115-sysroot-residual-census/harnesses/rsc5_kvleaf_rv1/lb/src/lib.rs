#![forbid(unsafe_code)]
#![allow(dead_code)]
//! kvleaf reviewer probe 1 (b, codegen-units 2): BTreeMap<[u8; 20], V>::clone fn pointers (rsc4_nearev_db's
//! ctx_cl) with the outer and inner IntoIter pins, for V = ([u8; 8] | [u32; 2], BTreeSet<nested [u8; 20]>) and
//! (BTreeSet<nested [u8; 20]>, u64). These matched nothing new; they are kept as inlining context for crate a.
use core::hint::black_box;
use std::collections::{btree_map, btree_set, BTreeMap, BTreeSet};
#[inline(never)]
pub fn ctx_cl<K: Ord + Clone + 'static, V: Clone + 'static>() {
    black_box(<BTreeMap<K, V> as Clone>::clone as fn(&BTreeMap<K, V>) -> BTreeMap<K, V>);
}
#[inline(never)]
pub fn pin_m<K: 'static, V: 'static>() {
    black_box(<btree_map::IntoIter<K, V> as Iterator>::next as fn(&mut btree_map::IntoIter<K, V>) -> Option<(K, V)>);
    black_box(<btree_map::IntoIter<K, V> as DoubleEndedIterator>::next_back as fn(&mut btree_map::IntoIter<K, V>) -> Option<(K, V)>);
    black_box(core::ptr::drop_in_place::<btree_map::IntoIter<K, V>> as unsafe fn(*mut btree_map::IntoIter<K, V>));
}
#[inline(never)]
pub fn pin_s<K: 'static>() {
    black_box(<btree_set::IntoIter<K> as Iterator>::next as fn(&mut btree_set::IntoIter<K>) -> Option<K>);
    black_box(<btree_set::IntoIter<K> as DoubleEndedIterator>::next_back as fn(&mut btree_set::IntoIter<K>) -> Option<K>);
    black_box(core::ptr::drop_in_place::<btree_set::IntoIter<K>> as unsafe fn(*mut btree_set::IntoIter<K>));
}
#[inline(never)]
pub fn run_all() {
    ctx_cl::<[u8; 20], ([u8; 8], BTreeSet<(([u8; 20],),)>)>();
    pin_m::<[u8; 20], ([u8; 8], BTreeSet<(([u8; 20],),)>)>();
    pin_s::<(([u8; 20],),)>();
    ctx_cl::<[u8; 20], ([u32; 2], BTreeSet<((([u8; 20],),),)>)>();
    pin_m::<[u8; 20], ([u32; 2], BTreeSet<((([u8; 20],),),)>)>();
    pin_s::<((([u8; 20],),),)>();
    ctx_cl::<[u8; 20], (BTreeSet<(((([u8; 20],),),),)>, u64)>();
    pin_m::<[u8; 20], (BTreeSet<(((([u8; 20],),),),)>, u64)>();
    pin_s::<(((([u8; 20],),),),)>();
}
