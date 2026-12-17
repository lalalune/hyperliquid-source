#![forbid(unsafe_code)]
#![allow(dead_code)]
//! nodeops reviewer probe 1: drops of 88-byte elements whose first field is a capacity-niche {VecDeque | BTreeMap}
//! (Result<VecDeque<_>, BTreeMap<_, _>>) and whose other 56 bytes are Copy, through several owners of [T]
//! (Vec, Box<[T]>, vec::IntoIter, VecDeque) so drop_in_place::<[T]> has many callers, beside the element's own
//! drop and the inner map's IntoIter::next; one fn pointer per #[inline(never)] fn.
use core::hint::black_box;
use std::collections::{btree_map, btree_set, BTreeMap, BTreeSet, VecDeque};

type S0 = Result<VecDeque<[u8; 32]>, BTreeSet<[u8; 32]>>;
type S1 = Result<VecDeque<[u64; 4]>, BTreeMap<u64, [u64; 3]>>;

#[inline(never)]
pub fn dv<T: 'static>() {
    black_box(core::ptr::drop_in_place::<Vec<T>> as unsafe fn(*mut Vec<T>));
}
#[inline(never)]
pub fn db<T: 'static>() {
    black_box(core::ptr::drop_in_place::<Box<[T]>> as unsafe fn(*mut Box<[T]>));
}
#[inline(never)]
pub fn di<T: 'static>() {
    black_box(core::ptr::drop_in_place::<std::vec::IntoIter<T>> as unsafe fn(*mut std::vec::IntoIter<T>));
}
#[inline(never)]
pub fn dd<T: 'static>() {
    black_box(core::ptr::drop_in_place::<VecDeque<T>> as unsafe fn(*mut VecDeque<T>));
}
#[inline(never)]
pub fn d1<T: 'static>() {
    black_box(core::ptr::drop_in_place::<T> as unsafe fn(*mut T));
}
#[inline(never)]
pub fn ns<T: Ord + 'static>() {
    black_box(<btree_set::IntoIter<T> as Iterator>::next as fn(&mut btree_set::IntoIter<T>) -> Option<T>);
}
#[inline(never)]
pub fn nm<K: 'static, V: 'static>() {
    black_box(<btree_map::IntoIter<K, V> as Iterator>::next as fn(&mut btree_map::IntoIter<K, V>) -> Option<(K, V)>);
}

pub fn run_all(n: usize) -> usize {
    if black_box(n) == 7 {
        dv::<(S0, [u64; 7])>();
        db::<(S0, [u64; 7])>();
        di::<(S0, [u64; 7])>();
        dd::<(S0, [u64; 7])>();
        d1::<S0>();
        ns::<[u8; 32]>();
        dv::<(S1, [u64; 7])>();
        db::<(S1, [u64; 7])>();
        di::<(S1, [u64; 7])>();
        dd::<(S1, [u64; 7])>();
        d1::<S1>();
        nm::<u64, [u64; 3]>();
    }
    n
}
