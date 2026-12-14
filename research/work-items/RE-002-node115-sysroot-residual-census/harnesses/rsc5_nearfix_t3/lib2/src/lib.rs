//! Round-5 near-miss fix, remove profile: the same map with one remove, so bulk_steal_left stays out of line.
#![forbid(unsafe_code)]
#![allow(dead_code)]
use std::collections::BTreeMap;
use std::hint::black_box;
use std::num::NonZeroU32;

fn nz32(i: usize) -> NonZeroU32 { NonZeroU32::new(i as u32 | 1).unwrap() }
fn k_a20(i: usize) -> [u8; 20] { let mut a = [0u8; 20]; a[0] = i as u8; a }
/// ([u8; 20], u64, ()): the trailing ZST lets rustc place the u64 at +0 and the array at +8, while the
/// derived PartialEq/Ord still compares the array first, as #115's DedupSortedIter::next does.
fn k_t3(i: usize) -> ([u8; 20], u64, ()) { (k_a20(i), i as u64, ()) }
fn v_nz3(i: usize) -> (NonZeroU32, u32, u32) { (nz32(i), i as u32, 0) }

/// FromIterator, one remove, iteration and drop of a BTreeMap<K, V>.
#[inline(never)]
pub fn collect_remove<K: Ord, V>(n: usize, fk: fn(usize) -> K, fv: fn(usize) -> V) -> usize {
    let mut v: Vec<(K, V)> = Vec::with_capacity(n);
    for i in 0..n {
        v.push((fk(i), fv(i)));
    }
    #[allow(unused_mut)]
    let mut m: BTreeMap<K, V> = black_box(v).into_iter().collect();
    let mut acc = 0;
    if m.remove(&fk(0)).is_some() {
        acc += 1;
    }
    for kv in m.iter() {
        black_box(kv);
        acc += 1;
    }
    drop(m);
    acc
}

pub fn run_all(n: usize) -> usize {
    let n = black_box(n);
    collect_remove(n, k_t3, v_nz3)
}
