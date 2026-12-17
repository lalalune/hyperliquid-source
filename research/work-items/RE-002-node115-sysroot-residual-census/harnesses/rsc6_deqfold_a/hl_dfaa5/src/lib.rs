#![forbid(unsafe_code)]
#![allow(dead_code, unused_imports)]
//! deqfold (a5): Result<VecDeque, BTreeMap> pair clones and BTreeMap clones, default codegen-units.
use std::collections::{BTreeMap, VecDeque};
use std::hint::black_box as bb;
use std::num::NonZeroU64;

pub type K32 = [u8; 32];
pub type K20 = [u8; 20];
pub type R1 = Result<VecDeque<(K32, [u64; 9])>, BTreeMap<K32, [u64; 9]>>;
pub type R2a = Result<VecDeque<(K20, [u64; 9])>, BTreeMap<K20, [u64; 9]>>;
pub type T64a = (R1, R2a);
pub type T48 = (R1, [u64; 2]);

#[inline(never)]
pub fn cl<T: Clone + 'static>() {
    bb(<T as Clone>::clone as fn(&T) -> T);
    bb(<[T]>::to_vec as fn(&[T]) -> Vec<T>);
    bb(<VecDeque<T> as Clone>::clone as fn(&VecDeque<T>) -> VecDeque<T>);
}
#[inline(never)]
pub fn map<K: Ord + Clone + 'static, V: Clone + 'static>() {
    bb(<BTreeMap<K, V> as Clone>::clone as fn(&BTreeMap<K, V>) -> BTreeMap<K, V>);
}
#[inline(never)]
pub fn run_all(_n: usize) {
    map::<K32, T64a>();
    map::<K32, T48>();
    cl::<T64a>();
    cl::<T48>();
    cl::<R1>();
    cl::<R2a>();
}
