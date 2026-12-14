#![forbid(unsafe_code)]
#![allow(dead_code, unused_imports)]
//! deqfold (b1): lone VecDeque<T>::clone fn pointers over byte-array-keyed records, codegen-units 2.
use std::collections::{BTreeMap, VecDeque};
use std::hint::black_box as bb;
use std::num::NonZeroU64;

#[inline(never)]
pub fn k0() {
    bb(<VecDeque<([u8; 20], [u64; 3])> as Clone>::clone as fn(&VecDeque<([u8; 20], [u64; 3])>) -> VecDeque<([u8; 20], [u64; 3])>);
}
#[inline(never)]
pub fn k1() {
    bb(<VecDeque<([u8; 20], [u64; 4])> as Clone>::clone as fn(&VecDeque<([u8; 20], [u64; 4])>) -> VecDeque<([u8; 20], [u64; 4])>);
}
#[inline(never)]
pub fn k2() {
    bb(<VecDeque<([u8; 20], [u32; 5])> as Clone>::clone as fn(&VecDeque<([u8; 20], [u32; 5])>) -> VecDeque<([u8; 20], [u32; 5])>);
}
#[inline(never)]
pub fn k3() {
    bb(<VecDeque<([u8; 20], [u8; 12])> as Clone>::clone as fn(&VecDeque<([u8; 20], [u8; 12])>) -> VecDeque<([u8; 20], [u8; 12])>);
}
#[inline(never)]
pub fn k4() {
    bb(<VecDeque<([u8; 4], [u64; 4])> as Clone>::clone as fn(&VecDeque<([u8; 4], [u64; 4])>) -> VecDeque<([u8; 4], [u64; 4])>);
}
#[inline(never)]
pub fn k5() {
    bb(<VecDeque<([u8; 32], [u32; 8])> as Clone>::clone as fn(&VecDeque<([u8; 32], [u32; 8])>) -> VecDeque<([u8; 32], [u32; 8])>);
}
#[inline(never)]
pub fn k6() {
    bb(<VecDeque<([u8; 20], [u64; 6])> as Clone>::clone as fn(&VecDeque<([u8; 20], [u64; 6])>) -> VecDeque<([u8; 20], [u64; 6])>);
}
#[inline(never)]
pub fn run_all(_n: usize) {
    k0();
    k1();
    k2();
    k3();
    k4();
    k5();
    k6();
}
