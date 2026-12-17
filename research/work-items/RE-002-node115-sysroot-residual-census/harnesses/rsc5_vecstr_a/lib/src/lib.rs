#![forbid(unsafe_code)]
#![allow(dead_code)]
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
type Rr<K, V> = Result<VecDeque<(K, V)>, BTreeMap<K, V>>;

fn rq<K: Clone + Ord, V: Clone>(n: usize) -> usize {
    let r: Rq<K, V> = Reverse(Ok(black_box(VecDeque::new())));
    let x = coldbr(&r, n);
    let k = x.is_some() as usize;
    black_box(x);
    k
}

fn rr<K: Clone + Ord, V: Clone>(n: usize) -> usize {
    let r: Rr<K, V> = Ok(black_box(VecDeque::new()));
    let x = coldbr(&r, n);
    let k = x.is_some() as usize;
    black_box(x);
    k
}

#[inline(never)]
pub fn ext_dq<T: Clone>(a: &mut VecDeque<T>, b: &VecDeque<T>) {
    a.extend(b.iter().cloned());
}

#[inline(never)]
pub fn ext_sl<T: Clone>(a: &mut VecDeque<T>, b: &[T]) {
    a.extend(b.iter().cloned());
}

pub fn pin<T: Clone + 'static>() {
    black_box(<VecDeque<T> as Clone>::clone as fn(&VecDeque<T>) -> VecDeque<T>);
}

pub fn run_all(n: usize) -> usize {
    let mut acc = 0;
    pin::<(String, Option<String>)>();
    pin::<(Vec<u8>, Option<String>)>();
    pin::<(String, Option<Vec<u8>>)>();
    pin::<(Vec<u8>, Option<Vec<u8>>)>();
    pin::<(String, String)>();
    // a: clone-only
    acc += rq::<String, Option<String>>(n);
    // b: clone + extend from VecDeque
    acc += rq::<Vec<u8>, Option<String>>(n);
    let mut d1: VecDeque<(Vec<u8>, Option<String>)> = black_box(VecDeque::new());
    ext_dq(&mut d1, &black_box(VecDeque::new()));
    black_box(&d1);
    // c: clone + extend from slice
    acc += rq::<String, Option<Vec<u8>>>(n);
    let mut d2: VecDeque<(String, Option<Vec<u8>>)> = black_box(VecDeque::new());
    ext_sl(&mut d2, black_box(&[][..]));
    black_box(&d2);
    // d: two outer clones sharing the inner types
    acc += rq::<Vec<u8>, Option<Vec<u8>>>(n);
    acc += rr::<Vec<u8>, Option<Vec<u8>>>(n);
    // e: (String, String) clone + extend from VecDeque
    acc += rq::<String, String>(n);
    let mut d3: VecDeque<(String, String)> = black_box(VecDeque::new());
    ext_dq(&mut d3, &black_box(VecDeque::new()));
    black_box(&d3);
    acc
}
