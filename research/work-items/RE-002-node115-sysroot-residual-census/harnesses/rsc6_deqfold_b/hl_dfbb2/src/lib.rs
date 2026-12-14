#![forbid(unsafe_code)]
#![allow(dead_code, unused_imports)]
//! deqfold (b2): VecDeque<T>::extend(iter().cloned()) over byte-array-keyed records, codegen-units 2.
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
    pin::<([u8; 20], [u64; 3])>();
    pin::<([u8; 20], [u64; 4])>();
    pin::<([u8; 20], [u32; 5])>();
    pin::<([u8; 20], [u8; 12])>();
    pin::<([u8; 4], [u64; 4])>();
    pin::<([u8; 32], [u32; 8])>();
    pin::<([u8; 20], [u64; 6])>();
}
