#![forbid(unsafe_code)]
#![allow(dead_code)]
//! vecstr reviewer probe rv1: the rsc5_vecstr_a scaffolding (cold-branch clone, VecDeque::clone fn pointer)
//! over Reverse<Result<VecDeque<(String, V)>, BTreeMap<String, V>>> for V = ([u8; 16], (Option<String>, (u8, u8, u8))),
//! a std tuple with #115's 48-byte value layout (16-byte Copy block at +0, Option<String> at +0x10, bytes at +0x28..+0x2a).
use std::cmp::Reverse;
use std::collections::{BTreeMap, VecDeque};
use std::hint::black_box;

#[cold]
#[inline(never)]
fn coldmark() {
    black_box(());
}

#[inline(never)]
pub fn coldbr<T: Clone>(a: &T, n: usize) -> Option<T> {
    if n == 7 {
        coldmark();
        Some(a.clone())
    } else {
        None
    }
}

type Rq<K, V> = Reverse<Result<VecDeque<(K, V)>, BTreeMap<K, V>>>;
type V3 = ([u8; 16], (Option<String>, (u8, u8, u8)));

fn rq<K: Clone + Ord, V: Clone>(n: usize) -> usize {
    let r: Rq<K, V> = Reverse(Ok(black_box(VecDeque::new())));
    let x = coldbr(&r, n);
    let k = x.is_some() as usize;
    black_box(x);
    k
}

pub fn pin<T: Clone + 'static>() {
    black_box(<VecDeque<T> as Clone>::clone as fn(&VecDeque<T>) -> VecDeque<T>);
}

pub fn run_all(n: usize) -> usize {
    pin::<(String, V3)>();
    rq::<String, V3>(n)
}
