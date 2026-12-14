#![forbid(unsafe_code)]
#![allow(dead_code)]
//! nodeops round 6 (p): BTreeMap<(IpAddr, u16), u64>::from_iter (stable sort_by key closure).
//! `fm` is harness code and never a candidate.
use core::hint::black_box;
use core::net::IpAddr;
use std::collections::BTreeMap;

#[inline(never)]
pub fn fm<K: Ord, V>(v: Vec<(K, V)>) -> BTreeMap<K, V> {
    v.into_iter().collect()
}

pub fn run_all(n: usize) -> usize {
    let n = black_box(n);
    let mut acc = 0usize;
    {
        let g = black_box(fm::<(IpAddr, u16), u64> as fn(Vec<((IpAddr, u16), u64)>) -> BTreeMap<(IpAddr, u16), u64>);
        acc += g(Vec::with_capacity(n & 1)).len();
    }
    acc
}
