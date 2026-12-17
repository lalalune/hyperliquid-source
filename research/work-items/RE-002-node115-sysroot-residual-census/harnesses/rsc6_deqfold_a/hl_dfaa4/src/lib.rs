#![forbid(unsafe_code)]
#![allow(dead_code, unused_imports)]
//! deqfold (a4): VecDeque<T>::extend(iter().cloned()), codegen-units 3.
use std::collections::{BTreeMap, VecDeque};
use std::hint::black_box as bb;
use std::num::NonZeroU64;

#[inline(never)]
pub fn dq_ext<T: Clone>(d: &mut VecDeque<T>, s: &VecDeque<T>) {
    d.extend(s.iter().cloned())
}
pub fn pin<T: Clone + 'static>() {
    bb(dq_ext::<T> as fn(&mut VecDeque<T>, &VecDeque<T>));
}
#[inline(never)]
pub fn run_all(_n: usize) {
    pin::<([u8; 32], [u64; 9])>();
    pin::<([u8; 20], [u64; 9])>();
    pin::<((([u64; 2], u64), NonZeroU64), u8)>();
    pin::<(([u64; 2], u64), (NonZeroU64, u8))>();
    pin::<((u64, [u64; 2]), (NonZeroU64, u8))>();
}
