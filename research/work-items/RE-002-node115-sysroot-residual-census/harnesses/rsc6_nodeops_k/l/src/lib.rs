#![forbid(unsafe_code)]
#![allow(dead_code)]
//! nodeops round 6 (l): BTreeSet::from_iter (stable sort with T::lt) over a pair whose first field is a
//! derive-only standin struct (i32, u32, u32) and whose second field is a u64. `fs` is harness code and
//! never a candidate.
use core::hint::black_box;
use std::collections::BTreeSet;

/// Layout stand-ins: derived impls only.
pub mod standin {
    /// Three 4-byte fields compared in declaration order (derived partial_cmp, no tuple chaining).
    #[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
    pub struct S3 { pub a: i32, pub b: u32, pub c: u32 }
}
use standin::*;

#[inline(never)]
pub fn fs<T: Ord>(v: Vec<T>) -> BTreeSet<T> {
    v.into_iter().collect()
}

pub fn run_all(n: usize) -> usize {
    let n = black_box(n);
    let mut acc = 0usize;
    {
        let g = black_box(fs::<(S3, u64)> as fn(Vec<(S3, u64)>) -> BTreeSet<(S3, u64)>);
        acc += g(Vec::with_capacity(n & 1)).len();
    }
    acc
}
