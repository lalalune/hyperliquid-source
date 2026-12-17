#![forbid(unsafe_code)]
#![allow(dead_code)]
//! btnode residual partition, codegen-units 2: BTreeMap<K, V>::insert instantiated through fn pointers, one
//! #[inline(never)] context per (K, V), for eleven std-only layouts; with two library CGUs the (&str, f64) insert stays
//! out of line with its key search inlined (memcmp key compare, f64 value in xmm0) as in the #115 bodies.
use core::hint::black_box;
use std::collections::BTreeMap;

#[inline(never)]
pub fn ctx_ins<K: Copy + Ord + 'static, V: Copy + 'static>() {
    black_box(BTreeMap::<K, V>::insert as fn(&mut BTreeMap<K, V>, K, V) -> Option<V>);
}

#[inline(never)]
pub fn run_all(_n: usize) {
    ctx_ins::<u32, Option<[u64; 5]>>();
    ctx_ins::<u32, (u64, u8)>();
    ctx_ins::<[u8; 20], Option<[u32; 15]>>();
    ctx_ins::<[u64; 2], ()>();
    ctx_ins::<(u64, u32, u32), ()>();
    ctx_ins::<&'static str, f64>();
    ctx_ins::<u64, (Option<u64>, [u64; 13])>();
    ctx_ins::<u64, Option<[u64; 15]>>();
    ctx_ins::<[u8; 20], Option<[u64; 12]>>();
    ctx_ins::<u64, (&'static str, [u64; 2])>();
    ctx_ins::<u64, [u64; 4]>();
}
