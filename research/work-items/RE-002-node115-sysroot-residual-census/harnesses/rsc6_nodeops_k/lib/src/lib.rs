#![forbid(unsafe_code)]
#![allow(dead_code)]
//! nodeops round 6 (k): BTreeMap::from_iter sort contexts over 16-byte keys that compare a reversed
//! u32 before a u64 (rustc places the u64 at +0 and the u32 at +8): a derive-only standin struct and
//! the std tuple (Reverse<u32>, u64, ()), each with a u64 value. `fm` is harness code and never a
//! candidate.
use core::cmp::Reverse;
use core::hint::black_box;
use std::collections::BTreeMap;

/// Layout stand-ins: derived impls only.
pub mod standin {
    use core::cmp::Reverse;
    /// A reversed u32 compared before a u64.
    #[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
    pub struct R12 { pub a: Reverse<u32>, pub b: u64 }
}
use standin::*;

#[inline(never)]
pub fn fm<K: Ord, V>(v: Vec<(K, V)>) -> BTreeMap<K, V> {
    v.into_iter().collect()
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
    m!(acc, n, R12, u64);
    m!(acc, n, (Reverse<u32>, u64, ()), u64);
    acc
}
