#![forbid(unsafe_code)]
//! nearfix reviewer probe rv2 (codegen-units = 4): stable-sort contexts for the #115 quicksort
//! instances 0x4e7c400 ([u8; 4]) and 0x4ec44f0 (&u64). <[T]>::sort over [u8; 4] and &u64 (as in
//! rsc2_c_qs3), BTreeSet collects over [u8; 4] (from a Vec and from btree_set::Difference, as in
//! rsc_e_rt), &u64 and BTreeMap<&u64, ()> collects (as in rsc4_btbulk_a), and rsc2_c_qs3's
//! <[T]>::sort_unstable vehicles that enlarge the shared::pivot CGU. so/su/fs/fd/fm are harness
//! code, reached through fn pointers; no harness closure or comparator in a std generic argument.
use std::collections::{BTreeMap, BTreeSet};
use std::hint::black_box;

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
#[inline(never)]
pub fn fs<T: Ord>(v: Vec<T>) -> BTreeSet<T> {
    v.into_iter().collect()
}
#[inline(never)]
pub fn fd(a: &BTreeSet<[u8; 4]>, b: &BTreeSet<[u8; 4]>) -> BTreeSet<[u8; 4]> {
    a.difference(b).cloned().collect()
}
#[inline(never)]
pub fn fm<K: Ord, V>(v: Vec<(K, V)>) -> BTreeMap<K, V> {
    v.into_iter().collect()
}
static X: u64 = 7;

pub fn run_all(n: usize) -> usize {
    let n = black_box(n);
    let mut acc = 0usize;
    { let g = black_box(so::<[u8; 4]> as fn(Vec<[u8; 4]>) -> Vec<[u8; 4]>); acc += g(Vec::with_capacity(n & 1)).len(); }
    { let g = black_box(so::<&'static u64> as fn(Vec<&'static u64>) -> Vec<&'static u64>); let mut v = Vec::with_capacity(n & 1); v.push(&X); acc += g(v).len(); }
    { let g = black_box(fs::<[u8; 4]> as fn(Vec<[u8; 4]>) -> BTreeSet<[u8; 4]>); acc += g(Vec::with_capacity(n & 1)).len(); }
    { let g = black_box(fs::<&'static u64> as fn(Vec<&'static u64>) -> BTreeSet<&'static u64>); acc += g(Vec::with_capacity(n & 1)).len(); }
    { let g = black_box(fm::<&'static u64, ()> as fn(Vec<(&'static u64, ())>) -> BTreeMap<&'static u64, ()>); acc += g(Vec::with_capacity(n & 1)).len(); }
    { let g = black_box(fd as fn(&BTreeSet<[u8; 4]>, &BTreeSet<[u8; 4]>) -> BTreeSet<[u8; 4]>); let a = BTreeSet::new(); acc += g(&a, &a).len(); }
    { let g = black_box(su::<u8> as fn(Vec<u8>) -> Vec<u8>); acc += g(Vec::with_capacity(n & 1)).len(); }
    { let g = black_box(su::<u16> as fn(Vec<u16>) -> Vec<u16>); acc += g(Vec::with_capacity(n & 1)).len(); }
    { let g = black_box(su::<u32> as fn(Vec<u32>) -> Vec<u32>); acc += g(Vec::with_capacity(n & 1)).len(); }
    { let g = black_box(su::<u64> as fn(Vec<u64>) -> Vec<u64>); acc += g(Vec::with_capacity(n & 1)).len(); }
    { let g = black_box(su::<i32> as fn(Vec<i32>) -> Vec<i32>); acc += g(Vec::with_capacity(n & 1)).len(); }
    { let g = black_box(su::<i64> as fn(Vec<i64>) -> Vec<i64>); acc += g(Vec::with_capacity(n & 1)).len(); }
    { let g = black_box(su::<(u64, u64)> as fn(Vec<(u64, u64)>) -> Vec<(u64, u64)>); acc += g(Vec::with_capacity(n & 1)).len(); }
    { let g = black_box(su::<[u8; 32]> as fn(Vec<[u8; 32]>) -> Vec<[u8; 32]>); acc += g(Vec::with_capacity(n & 1)).len(); }
    acc
}
