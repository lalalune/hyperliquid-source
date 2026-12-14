#![forbid(unsafe_code)]
//! Partition C round 2: std-only stable-sort vehicles for the #115 quicksort families
//! (K6 stand-in, [u64; 5]) and ((i32, u32, u32), [u32; 7]) (BTreeMap::from_iter), plus eight
//! `<[T]>::sort_unstable` vehicles over std types whose only role is to enlarge the
//! `core::slice::sort::shared::pivot` codegen unit. With this crate's codegen-units, rustc's CGU merge
//! (checked with -Z print-mono-items) then puts `merge::merge` into the `drift::sort` CGU while
//! `median3_rec` and `small_sort_general_with_scratch` stay outside the quicksort CGU: the #115
//! arrangement (drift::sort with merge inlined, median3_rec keeping its unused is_less argument,
//! small_sort out of line). `fi`/`so`/`su` are harness code and never candidates.

use std::collections::BTreeMap;
use std::hint::black_box;

/// Layout stand-ins: derived impls only (copied from rsc_a_bp).
pub mod standin {
    /// A fieldless six-variant enum (niche values 6..=255).
    #[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
    pub enum E6 { A, B, C, D, E, F }
    /// 64-byte key: three u64, a 32-byte array and a six-variant enum byte.
    #[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
    pub struct K6 { pub a: u64, pub b: u64, pub kind: E6, pub c: u64, pub hash: [u8; 32] }
}
use standin::*;

#[inline(never)]
pub fn fi<K: Ord, V>(v: Vec<(K, V)>) -> BTreeMap<K, V> {
    v.into_iter().collect()
}

#[inline(never)]
pub fn so<T: Ord>(mut v: Vec<T>) -> Vec<T> {
    v.sort();
    v
}


#[inline(never)]
pub fn su<T: Ord>(mut v: Vec<T>) -> Vec<T> {
    v.sort_unstable();
    v
}

pub fn run_all(n: usize) -> usize {
    let n = black_box(n);
    let mut acc = 0usize;
    { let g = black_box(fi::<K6, [u64; 5]> as fn(Vec<(K6, [u64; 5])>) -> BTreeMap<K6, [u64; 5]>); acc += g(Vec::with_capacity(n & 1)).len(); }
    { let g = black_box(fi::<(i32, u32, u32), [u32; 7]> as fn(Vec<((i32, u32, u32), [u32; 7])>) -> BTreeMap<(i32, u32, u32), [u32; 7]>); acc += g(Vec::with_capacity(n & 1)).len(); }
    { let g = black_box(su::<u8> as fn(Vec<u8>) -> Vec<u8>); acc += g(Vec::with_capacity(n & 1)).len(); }
    { let g = black_box(su::<u16> as fn(Vec<u16>) -> Vec<u16>); acc += g(Vec::with_capacity(n & 1)).len(); }
    { let g = black_box(su::<u32> as fn(Vec<u32>) -> Vec<u32>); acc += g(Vec::with_capacity(n & 1)).len(); }
    { let g = black_box(su::<u64> as fn(Vec<u64>) -> Vec<u64>); acc += g(Vec::with_capacity(n & 1)).len(); }
    { let g = black_box(su::<i8> as fn(Vec<i8>) -> Vec<i8>); acc += g(Vec::with_capacity(n & 1)).len(); }
    { let g = black_box(su::<i16> as fn(Vec<i16>) -> Vec<i16>); acc += g(Vec::with_capacity(n & 1)).len(); }
    { let g = black_box(su::<i32> as fn(Vec<i32>) -> Vec<i32>); acc += g(Vec::with_capacity(n & 1)).len(); }
    { let g = black_box(su::<i64> as fn(Vec<i64>) -> Vec<i64>); acc += g(Vec::with_capacity(n & 1)).len(); }
    acc
}
