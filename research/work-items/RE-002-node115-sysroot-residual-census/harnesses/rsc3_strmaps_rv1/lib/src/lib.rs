//! strmaps round 3 reviewer probe: VecDeque::insert_mut over 112-byte ([u8; 20], 88-byte two-String value)
//! with alternative nestings of the String pair (0x4549ea0 landing pad), and BTreeMap<u64, Option<(Vec<E24>, u64)>>
//! clone over other 24-byte Clone-not-Copy std elements (0x5212d90).
#![forbid(unsafe_code)]
#![allow(dead_code)]
use std::cell::Cell;
use std::collections::{BTreeMap, VecDeque};
use std::hint::black_box;
use std::ops::{Range, RangeInclusive};

#[inline(never)]
pub fn dq<T: 'static>() {
    black_box(VecDeque::<T>::insert as fn(&mut VecDeque<T>, usize, T));
    black_box(VecDeque::<T>::insert_mut as for<'a> fn(&'a mut VecDeque<T>, usize, T) -> &'a mut T);
    black_box(VecDeque::<T>::push_back as fn(&mut VecDeque<T>, T));
    black_box(core::ptr::drop_in_place::<VecDeque<T>> as unsafe fn(*mut VecDeque<T>));
}

#[inline(never)]
pub fn clones<K: Clone + 'static, V: Clone + 'static>() {
    black_box(<BTreeMap<K, V> as Clone>::clone as fn(&BTreeMap<K, V>) -> BTreeMap<K, V>);
    black_box(core::ptr::drop_in_place::<BTreeMap<K, V>> as unsafe fn(*mut BTreeMap<K, V>));
}

type S = String;

pub fn run_all(_n: usize) -> usize {
    dq::<([u8; 20], ((S, S), [u64; 5]))>();
    dq::<([u8; 20], ([u64; 5], (S, S)))>();
    dq::<([u8; 20], ((S, S), [u8; 40]))>();
    dq::<([u8; 20], (S, S), [u64; 5])>();
    clones::<u64, Option<(Vec<Cell<[u64; 3]>>, u64)>>();
    clones::<u64, Option<(Vec<RangeInclusive<u64>>, u64)>>();
    clones::<u64, Option<(Vec<(u64, Range<u64>)>, u64)>>();
    clones::<u64, Option<(Vec<Cell<(u64, u64, u64)>>, u64)>>();
    0
}
