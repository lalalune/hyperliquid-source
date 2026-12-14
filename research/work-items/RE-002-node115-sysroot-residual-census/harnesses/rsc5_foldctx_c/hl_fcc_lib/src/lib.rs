#![forbid(unsafe_code)]
//! Package foldctx round 5 (c): clones of the V128 record
//! (Result<VecDeque<(u64, [u64; 2])>, BTreeMap<u64, [u64; 2]>>, VecDeque<[u8; 32]>, Option<[u64; 5]>, [u64; 2])
//! and of VecDeque<(u64, V128)> and BTreeMap<u64, V128>, each taken as a function pointer.
use std::collections::{BTreeMap, VecDeque};
use std::hint::black_box as bb;

type V128 = (Result<VecDeque<(u64, [u64; 2])>, BTreeMap<u64, [u64; 2]>>, VecDeque<[u8; 32]>, Option<[u64; 5]>, [u64; 2]);

#[inline(never)]
pub fn ctx_vcl<V: Clone + 'static>() {
    bb(<V as Clone>::clone as fn(&V) -> V);
}

#[inline(never)]
pub fn ctx_dqc<V: Clone + 'static>() {
    bb(<VecDeque<V> as Clone>::clone as fn(&VecDeque<V>) -> VecDeque<V>);
}

#[inline(never)]
pub fn ctx_cl<K: Ord + Clone + 'static, V: Clone + 'static>() {
    bb(<BTreeMap<K, V> as Clone>::clone as fn(&BTreeMap<K, V>) -> BTreeMap<K, V>);
}

#[inline(never)]
pub fn run_all(_n: usize) {
    ctx_vcl::<V128>();
    ctx_dqc::<(u64, [u64; 2])>();
    ctx_dqc::<(u64, V128)>();
    ctx_cl::<u64, V128>();
}
