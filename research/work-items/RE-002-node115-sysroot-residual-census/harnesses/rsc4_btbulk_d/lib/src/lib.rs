#![forbid(unsafe_code)]
#![allow(dead_code)]
//! btbulk round 4 (d): the ([u8; 32], bool) VecDeque/BTreeMap pair behind #115's
//! Reverse<Result<VecDeque<T>, BTreeMap<K, V>>> clones, instantiated through fn pointers
//! (as in rsc3_strpairs_b) plus the internal out-of-line Reverse clone reached from a cold
//! branch, and a BTreeMap<[u8; 20], (u64, Option<bool>)> clone.
use std::cmp::Reverse;
use std::collections::{BTreeMap, VecDeque};
use std::hint::black_box;

#[inline(never)]
pub fn cl<T: Clone + 'static>() {
    black_box(<T as Clone>::clone as fn(&T) -> T);
    black_box(core::ptr::drop_in_place::<T> as unsafe fn(*mut T));
}

#[inline(never)]
pub fn res<T: Clone + 'static, M: Clone + 'static>() {
    cl::<VecDeque<T>>();
    cl::<M>();
    cl::<Result<VecDeque<T>, M>>();
    cl::<Result<M, VecDeque<T>>>();
}

#[cold]
#[inline(never)]
fn coldmark() {
    black_box(());
}

#[inline(never)]
pub fn coldbr<T: Clone>(a: &T, n: usize) -> Option<T> {
    if n == 7 {
        coldmark();
        Some(a.clone())
    } else {
        None
    }
}

#[inline(never)]
pub fn mc<K: Clone + Ord, V: Clone>(m: &BTreeMap<K, V>) -> usize {
    let x = m.clone();
    let n = x.len();
    black_box(x);
    n
}

pub fn run_all(n: usize) -> usize {
    res::<([u8; 32], bool), BTreeMap<[u8; 32], bool>>();
    let r: Reverse<Result<VecDeque<([u8; 32], bool)>, BTreeMap<[u8; 32], bool>>> = Reverse(Ok(black_box(VecDeque::new())));
    let x = coldbr(&r, n);
    let mut acc = x.is_some() as usize;
    black_box(x);
    acc += mc::<[u8; 20], (u64, Option<bool>)>(&black_box(BTreeMap::new()));
    acc
}
