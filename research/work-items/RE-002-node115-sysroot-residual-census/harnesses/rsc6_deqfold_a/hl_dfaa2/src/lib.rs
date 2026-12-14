#![forbid(unsafe_code)]
#![allow(dead_code, unused_imports)]
//! deqfold (a2): lone VecDeque<T>::clone fn pointers, codegen-units 2.
use std::collections::{BTreeMap, VecDeque};
use std::hint::black_box as bb;
use std::num::NonZeroU64;

#[inline(never)]
pub fn k0() {
    bb(<VecDeque<([u8; 32], [u64; 9])> as Clone>::clone as fn(&VecDeque<([u8; 32], [u64; 9])>) -> VecDeque<([u8; 32], [u64; 9])>);
}
#[inline(never)]
pub fn k1() {
    bb(<VecDeque<([u8; 20], [u64; 9])> as Clone>::clone as fn(&VecDeque<([u8; 20], [u64; 9])>) -> VecDeque<([u8; 20], [u64; 9])>);
}
#[inline(never)]
pub fn run_all(_n: usize) {
    k0();
    k1();
}
