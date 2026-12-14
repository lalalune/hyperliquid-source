#![forbid(unsafe_code)]
#![allow(dead_code)]
//! nodeops round 6 (m): BTreeMap::from_iter sort contexts over a derive-only two-variant standin key
//! (A(bool) | B(u64, three-variant enum)) with values [u64; 5], [u64; 4], [u64; 7], u64, plus 12 <[T]>::sort_unstable vehicles over std integer/array types that only change rustc's
//! codegen-unit merge of the sort modules. `fm`/`su` are harness code and never a candidate.
use core::hint::black_box;
use std::collections::BTreeMap;

/// Layout stand-ins: derived impls only.
pub mod standin {
    /// Three-variant fieldless enum.
    #[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
    pub enum E3 { V0, V1, V2 }
    /// Two-variant key: tag byte, a bool at +1, or a u64 at +8 and an E3 at +1.
    #[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
    pub enum K3 { A(bool), B(u64, E3) }
}
use standin::*;

#[inline(never)]
pub fn fm<K: Ord, V>(v: Vec<(K, V)>) -> BTreeMap<K, V> {
    v.into_iter().collect()
}

#[inline(never)]
pub fn su<T: Ord>(mut v: Vec<T>) -> Vec<T> {
    v.sort_unstable();
    v
}

macro_rules! m {
    ($acc:ident, $n:ident, $k:ty, $v:ty) => {{
        let g = black_box(fm::<$k, $v> as fn(Vec<($k, $v)>) -> BTreeMap<$k, $v>);
        $acc += g(Vec::with_capacity($n & 1)).len();
    }};
}

pub fn run_all(n: usize) -> usize {
    let n = black_box(n);
    let mut acc = 0usize;
    m!(acc, n, K3, [u64; 5]);
    m!(acc, n, K3, [u64; 4]);
    m!(acc, n, K3, [u64; 7]);
    m!(acc, n, K3, u64);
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
