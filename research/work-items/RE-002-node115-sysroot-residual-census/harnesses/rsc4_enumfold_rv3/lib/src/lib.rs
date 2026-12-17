#![forbid(unsafe_code)]
#![allow(dead_code, unused_imports)]
//! Package enumfold (round 4, reviewer probe over nested-tuple element types with a [u32; 3] tail): VecDeque<T>::clone, VecDeque<T>::extend(iter().cloned()) and
//! VecDeque<T>::extend(slice.iter().cloned()) over std-only element types (tuples, arrays, NonZero,
//! char, Option of tuples with a niche field) whose layout and per-field copy order were solved from
//! node #115's Cloned/Enumerate copy loops.
use std::cmp::Ordering;
use std::collections::VecDeque;
use std::hint::black_box as bb;
use std::num::NonZeroU64;

#[inline(never)]
pub fn dq_clone<T: Clone>(d: &VecDeque<T>) -> VecDeque<T> {
    d.clone()
}
#[inline(never)]
pub fn dq_ext<T: Clone>(d: &mut VecDeque<T>, s: &VecDeque<T>) {
    d.extend(s.iter().cloned())
}
#[inline(never)]
pub fn dq_exts<T: Clone>(d: &mut VecDeque<T>, s: &[T]) {
    d.extend(s.iter().cloned())
}
pub fn pin<T: Clone + 'static>() {
    bb(dq_clone::<T> as fn(&VecDeque<T>) -> VecDeque<T>);
    bb(<VecDeque<T> as Clone>::clone as fn(&VecDeque<T>) -> VecDeque<T>);
    bb(dq_ext::<T> as fn(&mut VecDeque<T>, &VecDeque<T>));
    bb(dq_exts::<T> as fn(&mut VecDeque<T>, &[T]));
}
#[inline(never)]
pub fn run_all(_n: usize) {
    pin::<((u64, [u64; 2]), (NonZeroU64, [u32; 3]))>();
    pin::<((u64, (u64, u64)), (NonZeroU64, (u32, u32, u32)))>();
    pin::<((u64, (u64, u64)), u64, (u32, u32, u32))>();
    pin::<((u64, [u64; 2]), u64, [u32; 3])>();
    pin::<((u64, [u64; 2], u64), [u32; 3])>();
    pin::<((u64, (u64, u64), u64), (u32, u32, u32))>();
    pin::<(([u64; 2], u64), u64, bool)>();
    pin::<(((u64, u64), u64), u64, bool)>();
    pin::<(NonZeroU64, [u64; 2], f64, u64, [u32; 3])>();
    pin::<(Option<NonZeroU64>, [u64; 2], f64, u64, [u32; 3])>();
    pin::<(NonZeroU64, (u64, u64), f64, u64, (u32, u32, u32))>();
}
