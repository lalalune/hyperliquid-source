#![forbid(unsafe_code)]
#![allow(dead_code, clippy::type_complexity)]
//! rsc5 enumglue reviewer probe 3 (context b): Vec<R>::clone and the drop glue of Vec<R>, [R] and R for
//! R = Result<VecDeque<(String, String)>, BTreeMap<String, String>> (#115 0x2321f50 clones a Vec of 32-byte
//! elements through an out-of-line VecDeque<(String, String)>::clone and BTreeMap<String, String> clone_subtree,
//! and unwinds through a [R] drop). Clones are reached through #[inline(never)] generic helpers (the rsc5_nearfix_rq
//! recipe) and fn pointers; harness code appears only as callers, never in a std generic argument.
use core::hint::black_box;
use core::ptr::drop_in_place;
use std::cmp::Reverse;
use std::collections::{BTreeMap, VecDeque};
pub type R = Result<VecDeque<(String, String)>, BTreeMap<String, String>>;
#[cold] #[inline(never)] fn coldmark() { black_box(()); }
#[inline(never)] pub fn coldbr<T: Clone>(a: &T, n: usize) -> Option<T> { if n == 7 { coldmark(); Some(a.clone()) } else { None } }
#[inline(never)] pub fn cl<T: Clone>(a: &T) -> T { a.clone() }
fn dq<T: Clone>(n: usize) -> usize { let d: VecDeque<T> = black_box(VecDeque::new()); let e = cl(&d); let k = e.len() + n; black_box(e); k }
fn vv<T: Clone>(n: usize) -> usize { let d: Vec<T> = black_box(Vec::new()); let e = cl(&d); let k = e.len() + n; black_box(e); k }
fn cb<T: Clone>(t: T, n: usize) -> usize { let x = coldbr(&t, n); let k = x.is_some() as usize; black_box(x); black_box(t); k }

#[inline(never)]
pub fn ptrs() {
    black_box(<Vec<R> as Clone>::clone as fn(&Vec<R>) -> Vec<R>);
    black_box(drop_in_place::<Vec<R>> as unsafe fn(*mut Vec<R>));
    black_box(drop_in_place::<[R]> as unsafe fn(*mut [R]));
    black_box(drop_in_place::<R> as unsafe fn(*mut R));
}

pub fn run_all(mut n: usize) -> usize {
    ptrs();
    n += dq::<(String, String)>(n);
    n += vv::<R>(n);
    n += cb(Vec::<R>::new(), n);
    n += cb(Reverse(Ok::<VecDeque<(String, String)>, BTreeMap<String, String>>(VecDeque::new())), n);
    n
}
