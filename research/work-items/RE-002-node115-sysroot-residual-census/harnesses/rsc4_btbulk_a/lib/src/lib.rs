#![forbid(unsafe_code)]
#![allow(dead_code)]
//! btbulk round 4: BTreeMap::from_iter (vec::IntoIter -> DedupSortedIter -> bulk_push) for
//! std-only K/V pairs, and an out-of-line internal Clone of
//! Reverse<Result<VecDeque<(K, V)>, BTreeMap<K, V>>> reached from a cold branch.
use std::cmp::{Ordering, Reverse};
use std::collections::{BTreeMap, VecDeque};
use std::hint::black_box;
use std::num::NonZero;

#[inline(never)]
pub fn c<K: Ord, V>(v: Vec<(K, V)>) -> usize {
    let m: BTreeMap<K, V> = v.into_iter().collect();
    let n = m.len();
    black_box(&m);
    n
}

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

fn rq<K: Clone + Ord, V: Clone>(n: usize) -> usize {
    let r: Rq<K, V> = Reverse(Ok(black_box(VecDeque::new())));
    let x = coldbr(&r, n);
    let k = x.is_some() as usize;
    black_box(x);
    k
}

pub fn run_all(n: usize) -> usize {
    let mut acc = 0;
    acc += c::<&'static [u8; 20], &'static [u8; 20]>(black_box(Vec::new()));
    acc += c::<&'static u64, &'static u64>(black_box(Vec::new()));
    acc += c::<&'static u64, ()>(black_box(Vec::new()));
    acc += c::<&'static str, f64>(black_box(Vec::new()));
    acc += c::<([u8; 20], Ordering), Option<NonZero<u64>>>(black_box(Vec::new()));
    acc += c::<[u8; 20], ([u8; 20], u64, bool)>(black_box(Vec::new()));
    acc += c::<[u8; 20], (u64, bool)>(black_box(Vec::new()));
    acc += c::<[u8; 20], ([u8; 20], [u8; 20], bool, bool)>(black_box(Vec::new()));
    acc += c::<[u8; 20], (u64, Option<bool>)>(black_box(Vec::new()));
    acc += c::<[u8; 20], (u64, u8)>(black_box(Vec::new()));
    acc += c::<[u8; 20], Option<u64>>(black_box(Vec::new()));
    acc += c::<[u8; 20], f64>(black_box(Vec::new()));
    acc += c::<[u8; 8], Option<u64>>(black_box(Vec::new()));
    acc += c::<NonZero<u32>, (u64, NonZero<u64>)>(black_box(Vec::new()));
    acc += c::<NonZero<u32>, NonZero<u64>>(black_box(Vec::new()));
    acc += c::<NonZero<u64>, Option<Ordering>>(black_box(Vec::new()));
    acc += c::<u64, NonZero<u64>>(black_box(Vec::new()));
    acc += rq::<NonZero<u64>, bool>(n);
    acc += rq::<String, bool>(n);
    acc += rq::<String, char>(n);
    acc += rq::<String, usize>(n);
    acc += rq::<[u8; 32], bool>(n);
    black_box(<VecDeque<([u8; 32], bool)> as Clone>::clone as fn(&VecDeque<([u8; 32], bool)>) -> VecDeque<([u8; 32], bool)>);
    acc += c::<[u8; 8], (u64, String)>(black_box(Vec::new()));
    acc += c::<NonZero<u32>, Option<Ordering>>(black_box(Vec::new()));
    acc
}
