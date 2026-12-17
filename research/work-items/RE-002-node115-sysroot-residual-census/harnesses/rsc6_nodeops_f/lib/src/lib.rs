#![forbid(unsafe_code)]
#![allow(dead_code)]
//! nodeops round 6 (f): BTreeMap::from_iter / BTreeSet::from_iter sort contexts over std keys and
//! derive-only standin keys. `fm`/`fs` are harness code and never candidates.
use core::hint::black_box;
use core::net::IpAddr;
use core::time::Duration;
use std::collections::{BTreeMap, BTreeSet};

/// Layout stand-ins: derived impls only.
pub mod standin {
    /// Two-variant enum: tag byte, a bool at +1, or a u64 at +8 and a u8 at +1.
    #[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
    pub enum K2 { A(bool), B(u64, u8) }
    /// Eight-variant fieldless enum (values 0..8).
    #[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
    pub enum E8 { A, B, C, D, E, F, G, H }
    /// Fifteen unit variants and a last dataful variant: niche-encoded tag 8..23.
    #[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
    pub enum K16 { A0, A1, A2, A3, A4, A5, A6, A7, A8, A9, A10, A11, A12, A13, A14, X(E8) }
}
use standin::*;

#[inline(never)]
pub fn fm<K: Ord, V>(v: Vec<(K, V)>) -> BTreeMap<K, V> {
    v.into_iter().collect()
}
#[inline(never)]
pub fn fs<T: Ord>(v: Vec<T>) -> BTreeSet<T> {
    v.into_iter().collect()
}

static T3: (i32, u32, u32) = (1, 2, 3);

macro_rules! m {
    ($acc:ident, $n:ident, $k:ty, $v:ty) => {{
        let g = black_box(fm::<$k, $v> as fn(Vec<($k, $v)>) -> BTreeMap<$k, $v>);
        $acc += g(Vec::with_capacity($n & 1)).len();
    }};
}
macro_rules! s {
    ($acc:ident, $n:ident, $t:ty) => {{
        let g = black_box(fs::<$t> as fn(Vec<$t>) -> BTreeSet<$t>);
        $acc += g(Vec::with_capacity($n & 1)).len();
    }};
}

pub fn run_all(n: usize) -> usize {
    let n = black_box(n);
    let mut acc = 0usize;
    m!(acc, n, K2, [u64; 5]);
    m!(acc, n, K2, [u64; 4]);
    m!(acc, n, K2, [u64; 7]);
    m!(acc, n, K2, u64);
    m!(acc, n, bool, [u64; 6]);
    m!(acc, n, K16, [u64; 3]);
    m!(acc, n, u64, String);
    m!(acc, n, u64, Vec<u64>);
    s!(acc, n, ((i32, u32, u32), u64));
    s!(acc, n, (i32, u32, u32, u64));
    m!(acc, n, (i32, u32, u32, u64), ());
    m!(acc, n, Option<u64>, Duration);
    m!(acc, n, Option<u64>, (u64, char));
    m!(acc, n, Duration, u64);
    m!(acc, n, (u64, u32), u64);
    m!(acc, n, u64, (String, [u64; 5]));
    m!(acc, n, Option<bool>, [u64; 3]);
    m!(acc, n, (i32, u32, u32), [u64; 6]);
    m!(acc, n, &'static (i32, u32, u32), bool);
    m!(acc, n, (IpAddr, u16), u64);
    if n == 99 { acc += T3.0 as usize; }
    acc
}
