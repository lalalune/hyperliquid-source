//! strmaps round 3 (drop / pop / clone / collect profile, default codegen-units) over layouts solved from #115:
//! - BTreeMap<[u8; 20], u128>: leaf 0x1a0 (16-byte align-16 array at 0, parent at 0xb0, 20-byte array at 0xb8),
//!   internal 0x200, no K/V drop (0x1537770);
//! - BTreeMap<u64, BTreeSet<[u8; 20]>>::pop_first: outer leaf 0x170, inner leaf 0xe8 (0x51d9aa0);
//! - BTreeMap<u64, Option<(Vec<T24>, u64)>>::clone: leaf 0x1c8 (32-byte values at 0, keys at 0x168), the value
//!   clone loops over 24-byte elements one by one (Clone, not Copy) (0x5212d90);
//! - BTreeMap<String, (String, u8)>::clone: leaf 0x2d8 (values at 0, String keys at 0x168) (0x24657d0);
//! - BTreeMap<u64, Vec<16-byte Copy>>::from_iter in another inlining context (0x4cc1f80).
//! Instantiated through fn pointers and fn-pointer arguments only: no harness closure in a std generic argument.
#![forbid(unsafe_code)]
#![allow(dead_code)]
use std::collections::{BTreeMap, BTreeSet};
use std::hint::black_box;

/// Layout stand-ins: plain types with derived impls only.
pub mod standin {
    /// 24-byte element that is Clone but not Copy.
    #[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Debug)]
    pub struct T24 { pub a: u64, pub b: u64, pub c: u64 }
}

#[inline(never)]
pub fn drop_only<T: 'static>() {
    black_box(core::ptr::drop_in_place::<T> as unsafe fn(*mut T));
}

#[inline(never)]
pub fn pops<K: Ord + 'static, V: 'static>() {
    black_box(BTreeMap::<K, V>::pop_first as fn(&mut BTreeMap<K, V>) -> Option<(K, V)>);
    black_box(BTreeMap::<K, V>::pop_last as fn(&mut BTreeMap<K, V>) -> Option<(K, V)>);
    black_box(core::ptr::drop_in_place::<BTreeMap<K, V>> as unsafe fn(*mut BTreeMap<K, V>));
}

#[inline(never)]
pub fn clones<K: Clone + 'static, V: Clone + 'static>() {
    black_box(<BTreeMap<K, V> as Clone>::clone as fn(&BTreeMap<K, V>) -> BTreeMap<K, V>);
    black_box(core::ptr::drop_in_place::<BTreeMap<K, V>> as unsafe fn(*mut BTreeMap<K, V>));
}

#[inline(never)]
pub fn collect<K: Ord, V>(n: usize, fk: fn(usize) -> K, fv: fn(usize) -> V) -> usize {
    let mut v: Vec<(K, V)> = Vec::with_capacity(n);
    for i in 0..n {
        v.push((fk(i), fv(i)));
    }
    let m: BTreeMap<K, V> = black_box(v).into_iter().collect();
    let mut acc = 0;
    for kv in m.iter() {
        black_box(kv);
        acc += 1;
    }
    drop(m);
    acc
}

fn k_u64(i: usize) -> u64 { i as u64 }
fn v_vt2(i: usize) -> Vec<(u64, u64)> { vec![(i as u64, 0)] }

type S = String;

pub fn run_all(n: usize) -> usize {
    drop_only::<BTreeMap<[u8; 20], u128>>();
    drop_only::<BTreeMap<u128, [u8; 20]>>();
    pops::<u64, BTreeSet<[u8; 20]>>();
    clones::<u64, Option<(Vec<standin::T24>, u64)>>();
    clones::<u64, Option<(Vec<(std::ops::Range<u64>, u64)>, u64)>>();
    clones::<S, (S, u8)>();
    clones::<S, (S, bool)>();
    collect(black_box(n), k_u64, v_vt2)
}
