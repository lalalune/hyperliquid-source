#![forbid(unsafe_code)]
//! nodeops round 6 (d): rsc2_c_qs3's stable-sort vehicles (BTreeMap::from_iter, <[T]>::sort and the
//! <[T]>::sort_unstable vehicles that enlarge the shared::pivot CGU) with a derive-only three-variant
//! fieldless enum key E3 in BTreeMap<E3, u64>::from_iter, so that drift::sort sees the 0..3 value range of
//! the key byte (#115's 1,436-byte drift::sort) while median3_rec stays in the quicksort CGU.
//! `fi`/`so`/`su` are harness code and never candidates.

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
    /// A fieldless three-variant enum: its loads carry the value range 0..3.
    #[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
    pub enum E3 { A, B, C }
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

static X: u64 = 7;

#[inline(never)]
pub fn su<T: Ord>(mut v: Vec<T>) -> Vec<T> {
    v.sort_unstable();
    v
}

pub fn run_all(n: usize) -> usize {
    let n = black_box(n);
    let mut acc = 0usize;
    { let g = black_box(fi::<u64, bool> as fn(Vec<(u64, bool)>) -> BTreeMap<u64, bool>); acc += g(Vec::with_capacity(n & 1)).len(); }
    { let g = black_box(fi::<u8, u64> as fn(Vec<(u8, u64)>) -> BTreeMap<u8, u64>); acc += g(Vec::with_capacity(n & 1)).len(); }
    { let g = black_box(fi::<E3, u64> as fn(Vec<(E3, u64)>) -> BTreeMap<E3, u64>); acc += g(Vec::with_capacity(n & 1)).len(); }
    { let g = black_box(fi::<u8, f64> as fn(Vec<(u8, f64)>) -> BTreeMap<u8, f64>); acc += g(Vec::with_capacity(n & 1)).len(); }
    { let g = black_box(fi::<u64, &'static u64> as fn(Vec<(u64, &'static u64)>) -> BTreeMap<u64, &'static u64>); acc += g(Vec::with_capacity(n & 1)).len(); }
    { let g = black_box(so::<[u8; 4]> as fn(Vec<[u8; 4]>) -> Vec<[u8; 4]>); acc += g(Vec::with_capacity(n & 1)).len(); }
    { let g = black_box(so::<&'static u64> as fn(Vec<&'static u64>) -> Vec<&'static u64>); let mut v = Vec::with_capacity(n & 1); v.push(&X); acc += g(v).len(); }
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
