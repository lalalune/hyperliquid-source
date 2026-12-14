#![forbid(unsafe_code)]
#![allow(dead_code)]
//! nodeops round 6 (p): BTreeMap<(IpAddr, u16), u64>::from_iter (stable sort_by key closure), plus 12 <[T]>::sort_unstable vehicles over std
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
    { let g = black_box(su::<i8> as fn(Vec<i8>) -> Vec<i8>); acc += g(Vec::with_capacity(n & 1)).len(); }
    { let g = black_box(su::<i16> as fn(Vec<i16>) -> Vec<i16>); acc += g(Vec::with_capacity(n & 1)).len(); }
    { let g = black_box(su::<i32> as fn(Vec<i32>) -> Vec<i32>); acc += g(Vec::with_capacity(n & 1)).len(); }
    { let g = black_box(su::<i64> as fn(Vec<i64>) -> Vec<i64>); acc += g(Vec::with_capacity(n & 1)).len(); }
    { let g = black_box(su::<u128> as fn(Vec<u128>) -> Vec<u128>); acc += g(Vec::with_capacity(n & 1)).len(); }
    { let g = black_box(su::<(u32, u32)> as fn(Vec<(u32, u32)>) -> Vec<(u32, u32)>); acc += g(Vec::with_capacity(n & 1)).len(); }
    { let g = black_box(su::<(u64, u64)> as fn(Vec<(u64, u64)>) -> Vec<(u64, u64)>); acc += g(Vec::with_capacity(n & 1)).len(); }
    { let g = black_box(su::<[u8; 32]> as fn(Vec<[u8; 32]>) -> Vec<[u8; 32]>); acc += g(Vec::with_capacity(n & 1)).len(); }
    acc
}
