#![forbid(unsafe_code)]
//! deqfold reviewer probe (r1c, codegen-units 2): a lone VecDeque<T1>::clone fn pointer for
//! T1 = (([u64; 2], u64), (NonZeroU64, u8)), and lone tuple clones of
//! (String | Vec<u8>, String | Vec<u8>, Result<VecDeque<T1>, BTreeMap<[u8; 20], (u64, Option<bool>)>>, u64, u64, u32, [u8; 20], u8).
use std::collections::{BTreeMap, VecDeque};
use std::hint::black_box as bb;
use std::num::NonZeroU64;

pub type T1 = (([u64; 2], u64), (NonZeroU64, u8));
pub type R = Result<VecDeque<T1>, BTreeMap<[u8; 20], (u64, Option<bool>)>>;
pub type E1 = (String, String, R, u64, u64, u32, [u8; 20], u8);
pub type E2 = (Vec<u8>, Vec<u8>, R, u64, u64, u32, [u8; 20], u8);

#[inline(never)]
pub fn k0() {
    bb(<VecDeque<T1> as Clone>::clone as fn(&VecDeque<T1>) -> VecDeque<T1>);
}
#[inline(never)]
pub fn k1() {
    bb(<E1 as Clone>::clone as fn(&E1) -> E1);
}
#[inline(never)]
pub fn k2() {
    bb(<E2 as Clone>::clone as fn(&E2) -> E2);
}
#[inline(never)]
pub fn run_all(_n: usize) {
    k0();
    k1();
    k2();
}
