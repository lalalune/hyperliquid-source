#![forbid(unsafe_code)]
#![allow(dead_code)]
//! nearhit round 6 (d): OccupiedEntry::remove_entry over BTreeMap<[u8; 32], (u64, BTreeMap<([u8; 1],), [u64; 0]>, [u64; 4])> beside the inner map drop glue
use core::hint::black_box;
use std::collections::{btree_map, BTreeMap, BTreeSet, VecDeque};
#[inline(never)]
fn dm<K: 'static, V: 'static>() {
    black_box(core::ptr::drop_in_place::<BTreeMap<K, V>> as unsafe fn(*mut BTreeMap<K, V>));
}
#[inline(never)]
fn dv<V: 'static>() {
    black_box(core::ptr::drop_in_place::<V> as unsafe fn(*mut V));
}
#[inline(never)]
fn oe<K: Ord + 'static, V: 'static>() {
    black_box(btree_map::OccupiedEntry::<'static, K, V>::remove_entry as fn(btree_map::OccupiedEntry<'static, K, V>) -> (K, V));
}
#[inline(never)]
fn rm<K: Ord + 'static, V: 'static>() {
    black_box(BTreeMap::<K, V>::remove::<K> as fn(&mut BTreeMap<K, V>, &K) -> Option<V>);
}
pub fn run_all(n: usize) -> usize {
    oe::<[u8; 32], (u64, BTreeMap<([u8; 1],), [u64; 0]>, [u64; 4])>();
    dm::<([u8; 1],), [u64; 0]>();
    oe::<[u8; 32], (u64, BTreeSet<u8>, [u64; 4])>();
    n
}
