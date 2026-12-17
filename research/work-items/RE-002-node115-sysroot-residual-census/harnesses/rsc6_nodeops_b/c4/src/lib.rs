#![forbid(unsafe_code)]
#![allow(dead_code)]
//! nodeops round 6 (b): one crate per codegen-units setting with the same content: BTreeMap<u8, u64>::from_iter
//! (stable sort_by closure: quicksort, drift::sort, small_sort), BTreeMap<&[u8], V>::remove::<[u8]> alone, and
//! VacantEntry::insert_entry over u32 keys; all reached through fn pointers.
use core::hint::black_box;
use std::collections::btree_map::{BTreeMap, VacantEntry};

type O5 = Option<Option<Option<Option<Option<[u64; 6]>>>>>;

#[inline(never)]
pub fn fm<K: Ord, V>(v: Vec<(K, V)>) -> BTreeMap<K, V> {
    v.into_iter().collect()
}
#[inline(never)]
pub fn rmq<V: 'static>() {
    black_box(BTreeMap::<&'static [u8], V>::remove::<[u8]> as fn(&mut BTreeMap<&'static [u8], V>, &[u8]) -> Option<V>);
}
#[inline(never)]
pub fn rms<V: 'static>() {
    black_box(BTreeMap::<&'static str, V>::remove::<str> as fn(&mut BTreeMap<&'static str, V>, &str) -> Option<V>);
}
#[inline(never)]
pub fn ie<K: Ord + 'static, V: 'static>() {
    black_box(VacantEntry::<'static, K, V>::insert_entry as fn(VacantEntry<'static, K, V>, V) -> std::collections::btree_map::OccupiedEntry<'static, K, V>);
}

pub fn run_all(n: usize) -> usize {
    let n = black_box(n);
    let mut acc = 0usize;
    { let g = black_box(fm::<u8, u64> as fn(Vec<(u8, u64)>) -> BTreeMap<u8, u64>); acc += g(Vec::with_capacity(n & 1)).len(); }
    if n == 7 {
        rmq::<O5>();
        rmq::<[u64; 7]>();
        rms::<O5>();
        ie::<u32, (u64, u8)>();
        ie::<u32, Option<[u64; 5]>>();
    }
    acc
}
