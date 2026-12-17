#![forbid(unsafe_code)]
#![allow(dead_code)]
//! nearev round 4: BTreeMap::from_iter collect profile (stable sort, DedupSortedIter, bulk_push,
//! iteration, drop) as in rsc2_a1_col / rsc3_strpairs_c, for 20-byte keys with 2-byte values whose
//! niche byte has three valid values ((Option<bool>, u8) and permutations; #115's Peekable niche
//! constants are 3/4, not (bool, bool)'s 2/3) and with Vec<[u64; 6]> values (48-byte elements).
//! Keys and values come from fn pointers, never from harness closures in std generic arguments.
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
fn u5(i: usize) -> [u32; 5] { [i as u32, 0, 0, 0, 0] }
fn u64v(i: usize) -> u64 { i as u64 }
fn ob(i: usize) -> Option<bool> { if i & 4 == 0 { None } else { Some(i & 1 == 0) } }
fn obu8(i: usize) -> (Option<bool>, u8) { (ob(i), i as u8) }
fn u8ob(i: usize) -> (u8, Option<bool>) { (i as u8, ob(i)) }
fn obob(i: usize) -> (Option<bool>, Option<bool>) { (ob(i), ob(i >> 1)) }
fn vec48(i: usize) -> Vec<[u64; 6]> { vec![[i as u64; 6]] }
fn sos(i: usize) -> (String, Option<String>) { (s(i), os(i)) }

pub fn run_all(n: usize) -> usize {
    let n = black_box(n);
    let mut acc = 0usize;
    acc = acc.wrapping_add(collect(n, k_u64b, s));
    acc = acc.wrapping_add(collect(n, a16, u64v));
    acc = acc.wrapping_add(collect(n, a20, a36));
    acc = acc.wrapping_add(collect(n, a20, obu8));
    acc = acc.wrapping_add(collect(n, a20, u8ob));
    acc = acc.wrapping_add(collect(n, a20, obob));
    acc = acc.wrapping_add(collect(n, u3, vb));
    acc = acc.wrapping_add(collect(n, s, sos));
    acc = acc.wrapping_add(collect(n, a20, vec48));
    acc = acc.wrapping_add(collect(n, u5, vec48));
    acc = acc.wrapping_add(collect_set(n, k_u8u64));
    acc = acc.wrapping_add(collect_set(n, k_bu64));
    acc = acc.wrapping_add(collect_set(n, k_ou64));
    acc
}
