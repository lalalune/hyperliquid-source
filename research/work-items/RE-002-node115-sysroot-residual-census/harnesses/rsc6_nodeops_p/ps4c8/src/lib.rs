#![forbid(unsafe_code)]
#![allow(dead_code)]
//! nodeops round 6 (p): BTreeMap<(IpAddr, u16), u64>::from_iter (stable sort_by key closure), plus 4 <[T]>::sort_unstable vehicles over std
//! integer/array types that only change rustc's codegen-unit merge of the sort modules.
//! `fm`/`su` are harness code and never a candidate.
use core::hint::black_box;
use core::net::IpAddr;
use std::collections::BTreeMap;

#[inline(never)]
pub fn fm<K: Ord, V>(v: Vec<(K, V)>) -> BTreeMap<K, V> {
    v.into_iter().collect()
}

#[inline(never)]
pub fn su<T: Ord>(mut v: Vec<T>) -> Vec<T> {
    v.sort_unstable();
    v
}

pub fn run_all(n: usize) -> usize {
    let n = black_box(n);
    let mut acc = 0usize;
    {
        let g = black_box(fm::<(IpAddr, u16), u64> as fn(Vec<((IpAddr, u16), u64)>) -> BTreeMap<(IpAddr, u16), u64>);
        acc += g(Vec::with_capacity(n & 1)).len();
    }
    { let g = black_box(su::<u8> as fn(Vec<u8>) -> Vec<u8>); acc += g(Vec::with_capacity(n & 1)).len(); }
    { let g = black_box(su::<u16> as fn(Vec<u16>) -> Vec<u16>); acc += g(Vec::with_capacity(n & 1)).len(); }
    { let g = black_box(su::<u32> as fn(Vec<u32>) -> Vec<u32>); acc += g(Vec::with_capacity(n & 1)).len(); }
    { let g = black_box(su::<u64> as fn(Vec<u64>) -> Vec<u64>); acc += g(Vec::with_capacity(n & 1)).len(); }
    acc
}
