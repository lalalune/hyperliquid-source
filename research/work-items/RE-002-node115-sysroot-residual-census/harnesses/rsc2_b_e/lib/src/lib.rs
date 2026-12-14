#![forbid(unsafe_code)]
#![allow(dead_code)]
//! std-only clones of one-field std wrappers (1-tuple, [_; 1], core::cmp::Reverse, core::num::Wrapping, ManuallyDrop) around
//! Result<VecDeque<T>, M> / Result<M, VecDeque<T>>, for the 153/183-byte residual node #115 clone FDEs that clone a
//! VecDeque-or-map enum into a stack temporary and then move it into the destination (partition B, round 2).
use core::cmp::Reverse;
use core::hint::black_box;
use core::mem::ManuallyDrop;
use core::num::Wrapping;
use std::collections::{BTreeMap, BTreeSet, VecDeque};

#[inline(never)]
pub fn one<R: Clone + 'static>() {
    black_box(<(R,) as Clone>::clone as fn(&(R,)) -> (R,));
    black_box(<[R; 1] as Clone>::clone as fn(&[R; 1]) -> [R; 1]);
    black_box(<Reverse<R> as Clone>::clone as fn(&Reverse<R>) -> Reverse<R>);
    black_box(<Wrapping<R> as Clone>::clone as fn(&Wrapping<R>) -> Wrapping<R>);
    black_box(<ManuallyDrop<R> as Clone>::clone as fn(&ManuallyDrop<R>) -> ManuallyDrop<R>);
    black_box(<((R,),) as Clone>::clone as fn(&((R,),)) -> ((R,),));
}
#[inline(never)]
pub fn w<T: Clone + 'static, M: Clone + 'static>() {
    one::<Result<VecDeque<T>, M>>();
    one::<Result<M, VecDeque<T>>>();
}
#[inline(never)]
pub fn run_all(_n: usize) {
    w::<(Vec<u8>, bool), BTreeMap<bool, Vec<u8>>>();
    w::<(Vec<u8>, u8), BTreeMap<bool, Vec<u8>>>();
    w::<(Vec<u8>, u32), BTreeMap<bool, Vec<u8>>>();
    w::<(Vec<u8>, u64), BTreeMap<bool, Vec<u8>>>();
    w::<(String, bool), BTreeMap<bool, Vec<u8>>>();
    w::<(String, u64), BTreeMap<bool, Vec<u8>>>();
    w::<(Vec<u8>, i64), BTreeMap<bool, Vec<u8>>>();
    w::<(Vec<u8>, usize), BTreeMap<bool, Vec<u8>>>();
    w::<(Vec<u8>, bool), BTreeMap<u8, Vec<u8>>>();
    w::<(Vec<u8>, u8), BTreeMap<u8, Vec<u8>>>();
    w::<(Vec<u8>, u32), BTreeMap<u8, Vec<u8>>>();
    w::<(Vec<u8>, u64), BTreeMap<u8, Vec<u8>>>();
    w::<(String, bool), BTreeMap<u8, Vec<u8>>>();
    w::<(String, u64), BTreeMap<u8, Vec<u8>>>();
    w::<(Vec<u8>, i64), BTreeMap<u8, Vec<u8>>>();
    w::<(Vec<u8>, usize), BTreeMap<u8, Vec<u8>>>();
    w::<(Vec<u8>, bool), BTreeMap<bool, String>>();
    w::<(Vec<u8>, u8), BTreeMap<bool, String>>();
    w::<(Vec<u8>, u32), BTreeMap<bool, String>>();
    w::<(Vec<u8>, u64), BTreeMap<bool, String>>();
    w::<(String, bool), BTreeMap<bool, String>>();
    w::<(String, u64), BTreeMap<bool, String>>();
    w::<(Vec<u8>, i64), BTreeMap<bool, String>>();
    w::<(Vec<u8>, usize), BTreeMap<bool, String>>();
    w::<(Vec<u8>, bool), BTreeMap<u8, String>>();
    w::<(Vec<u8>, u8), BTreeMap<u8, String>>();
    w::<(Vec<u8>, u32), BTreeMap<u8, String>>();
    w::<(Vec<u8>, u64), BTreeMap<u8, String>>();
    w::<(String, bool), BTreeMap<u8, String>>();
    w::<(String, u64), BTreeMap<u8, String>>();
    w::<(Vec<u8>, i64), BTreeMap<u8, String>>();
    w::<(Vec<u8>, usize), BTreeMap<u8, String>>();
    w::<(Vec<u8>, bool), BTreeMap<u8, (u64, u64, u64)>>();
    w::<(Vec<u8>, u8), BTreeMap<u8, (u64, u64, u64)>>();
    w::<(Vec<u8>, u32), BTreeMap<u8, (u64, u64, u64)>>();
    w::<(Vec<u8>, u64), BTreeMap<u8, (u64, u64, u64)>>();
    w::<(String, bool), BTreeMap<u8, (u64, u64, u64)>>();
    w::<(String, u64), BTreeMap<u8, (u64, u64, u64)>>();
    w::<(Vec<u8>, i64), BTreeMap<u8, (u64, u64, u64)>>();
    w::<(Vec<u8>, usize), BTreeMap<u8, (u64, u64, u64)>>();
    w::<(Vec<u8>, bool), BTreeMap<i8, Vec<u8>>>();
    w::<(Vec<u8>, u8), BTreeMap<i8, Vec<u8>>>();
    w::<(Vec<u8>, u32), BTreeMap<i8, Vec<u8>>>();
    w::<(Vec<u8>, u64), BTreeMap<i8, Vec<u8>>>();
    w::<(String, bool), BTreeMap<i8, Vec<u8>>>();
    w::<(String, u64), BTreeMap<i8, Vec<u8>>>();
    w::<(Vec<u8>, i64), BTreeMap<i8, Vec<u8>>>();
    w::<(Vec<u8>, usize), BTreeMap<i8, Vec<u8>>>();
    w::<(Vec<u8>, bool), BTreeSet<[u8; 20]>>();
    w::<(Vec<u8>, u8), BTreeSet<[u8; 20]>>();
    w::<(Vec<u8>, u32), BTreeSet<[u8; 20]>>();
    w::<(Vec<u8>, u64), BTreeSet<[u8; 20]>>();
    w::<(String, bool), BTreeSet<[u8; 20]>>();
    w::<(String, u64), BTreeSet<[u8; 20]>>();
    w::<(Vec<u8>, i64), BTreeSet<[u8; 20]>>();
    w::<(Vec<u8>, usize), BTreeSet<[u8; 20]>>();
    w::<(Vec<u8>, bool), BTreeSet<u64>>();
    w::<(Vec<u8>, u8), BTreeSet<u64>>();
    w::<(Vec<u8>, u32), BTreeSet<u64>>();
    w::<(Vec<u8>, u64), BTreeSet<u64>>();
    w::<(String, bool), BTreeSet<u64>>();
    w::<(String, u64), BTreeSet<u64>>();
    w::<(Vec<u8>, i64), BTreeSet<u64>>();
    w::<(Vec<u8>, usize), BTreeSet<u64>>();
    w::<(Vec<u8>, bool), BTreeSet<u32>>();
    w::<(Vec<u8>, u8), BTreeSet<u32>>();
    w::<(Vec<u8>, u32), BTreeSet<u32>>();
    w::<(Vec<u8>, u64), BTreeSet<u32>>();
    w::<(String, bool), BTreeSet<u32>>();
    w::<(String, u64), BTreeSet<u32>>();
    w::<(Vec<u8>, i64), BTreeSet<u32>>();
    w::<(Vec<u8>, usize), BTreeSet<u32>>();
    w::<(Vec<u8>, bool), BTreeSet<[u8; 48]>>();
    w::<(Vec<u8>, u8), BTreeSet<[u8; 48]>>();
    w::<(Vec<u8>, u32), BTreeSet<[u8; 48]>>();
    w::<(Vec<u8>, u64), BTreeSet<[u8; 48]>>();
    w::<(String, bool), BTreeSet<[u8; 48]>>();
    w::<(String, u64), BTreeSet<[u8; 48]>>();
    w::<(Vec<u8>, i64), BTreeSet<[u8; 48]>>();
    w::<(Vec<u8>, usize), BTreeSet<[u8; 48]>>();
}
