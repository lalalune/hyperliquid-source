//! Partition A1 collect layouts (collect + remove profile: a removal gives BalancingContext::bulk_steal_left a second caller): BTreeMap<K, V>::from_iter and BTreeSet<K>::from_iter
//! (stable sort, DedupSortedIter, bulk_push), iteration and drop, for the key/value types that
//! rsc2_a1_ins showed #115 uses (its sort and BalancingContext windows matched) and the insert-matched
//! types. Keys and values come from fn pointers, never from harness closures in std generic arguments.
#![forbid(unsafe_code)]
#![allow(dead_code)]
use std::collections::{BTreeMap, BTreeSet};
use std::hint::black_box;

#[inline(never)]
pub fn collect<K: Ord, V>(n: usize, fk: fn(usize) -> K, fv: fn(usize) -> V) -> usize {
    let mut v: Vec<(K, V)> = Vec::with_capacity(n);
    for i in 0..n {
        v.push((fk(i), fv(i)));
    }
    #[allow(unused_mut)]
    let mut m: BTreeMap<K, V> = black_box(v).into_iter().collect();
    let first = m.first_key_value().is_some();
    if first { if let Some(e) = m.first_entry() { black_box(e.remove()); } }
    let mut acc = 0;
    for kv in m.iter() {
        black_box(kv);
        acc += 1;
    }
    drop(m);
    acc
}

#[inline(never)]
pub fn collect_set<K: Ord>(n: usize, fk: fn(usize) -> K) -> usize {
    let mut v: Vec<K> = Vec::with_capacity(n);
    for i in 0..n {
        v.push(fk(i));
    }
    #[allow(unused_mut)]
    let mut m: BTreeSet<K> = black_box(v).into_iter().collect();
    black_box(m.pop_first());
    let mut acc = 0;
    for k in m.iter() {
        black_box(k);
        acc += 1;
    }
    drop(m);
    acc
}

fn s(i: usize) -> String { i.to_string() }
fn os(i: usize) -> Option<String> { if i & 1 == 0 { None } else { Some(i.to_string()) } }
fn vb(i: usize) -> Vec<u8> { vec![i as u8] }
fn k_u64b(i: usize) -> (u64, bool) { (i as u64, i & 1 == 0) }
fn k_u8u64(i: usize) -> (u8, u64) { (i as u8, i as u64) }
fn k_bu64(i: usize) -> (bool, u64) { (i & 1 == 0, i as u64) }
fn k_ou64(i: usize) -> Option<u64> { if i & 3 == 0 { None } else { Some(i as u64) } }
fn a16(i: usize) -> [u8; 16] { let mut a = [0u8; 16]; a[0] = i as u8; a }
fn a20(i: usize) -> [u8; 20] { let mut a = [0u8; 20]; a[0] = i as u8; a }
fn a36(i: usize) -> [u8; 36] { let mut a = [0u8; 36]; a[0] = i as u8; a }
fn u3(i: usize) -> [u32; 3] { [i as u32, 0, 0] }
fn u64v(i: usize) -> u64 { i as u64 }
fn bb(i: usize) -> (bool, bool) { (i & 1 == 0, i & 2 == 0) }
fn sos(i: usize) -> (String, Option<String>) { (s(i), os(i)) }

pub fn run_all(n: usize) -> usize {
    let n = black_box(n);
    let mut acc = 0usize;
    acc = acc.wrapping_add(collect(n, k_u64b, s));
    acc = acc.wrapping_add(collect(n, a16, u64v));
    acc = acc.wrapping_add(collect(n, a20, a36));
    acc = acc.wrapping_add(collect(n, a20, bb));
    acc = acc.wrapping_add(collect(n, u3, vb));
    acc = acc.wrapping_add(collect(n, s, sos));
    acc = acc.wrapping_add(collect_set(n, k_u8u64));
    acc = acc.wrapping_add(collect_set(n, k_bu64));
    acc = acc.wrapping_add(collect_set(n, k_ou64));
    acc
}
