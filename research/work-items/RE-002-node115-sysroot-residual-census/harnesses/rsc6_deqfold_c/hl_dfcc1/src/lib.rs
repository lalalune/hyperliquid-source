#![forbid(unsafe_code)]
#![allow(dead_code, unused_imports)]
//! deqfold (c1): lone VecDeque<T>::clone fn pointers over [u8; 20]-keyed nested records, codegen-units 2.
use std::collections::{BTreeMap, VecDeque};
use std::hint::black_box as bb;
use std::num::NonZeroU64;

#[inline(never)]
pub fn k0() {
    bb(<VecDeque<([u8; 20], ([u8; 16], [u8; 12]))> as Clone>::clone as fn(&VecDeque<([u8; 20], ([u8; 16], [u8; 12]))>) -> VecDeque<([u8; 20], ([u8; 16], [u8; 12]))>);
}
#[inline(never)]
pub fn k1() {
    bb(<VecDeque<([u8; 20], ([u8; 20], bool))> as Clone>::clone as fn(&VecDeque<([u8; 20], ([u8; 20], bool))>) -> VecDeque<([u8; 20], ([u8; 20], bool))>);
}
#[inline(never)]
pub fn run_all(_n: usize) {
    k0();
    k1();
}
