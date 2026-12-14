#![forbid(unsafe_code)]
//! Partition C (sort and deque): std-only vehicles for the stable quicksort that
//! `BTreeMap::from_iter` runs over `Vec<(K, V)>` (comparator: alloc's own key-compare closure)
//! and for `VecDeque::spec_extend` over cloned/copied slice iterators.
//! Every matched generic is instantiated over std types only; the `fi`/`dq_*` wrappers are
//! harness code that is never itself a candidate.

use std::collections::{BTreeMap, VecDeque};
use std::hint::black_box;

#[inline(never)]
pub fn fi<K: Ord, V>(v: Vec<(K, V)>) -> BTreeMap<K, V> {
    v.into_iter().collect()
}

#[inline(never)]
pub fn dq_ext_cloned<T: Clone>(d: &mut VecDeque<T>, s: &[T]) {
    d.extend(s.iter().cloned());
}

#[inline(never)]
pub fn dq_ext_copied<T: Copy>(d: &mut VecDeque<T>, s: &[T]) {
    d.extend(s.iter().copied());
}

#[inline(never)]
pub fn dq_ext_vec<T>(d: &mut VecDeque<T>, v: Vec<T>) {
    d.extend(v);
}

macro_rules! fis {
    ($acc:ident, $n:ident; $(($k:ty, $v:ty)),* $(,)?) => {$(
        let g = black_box(fi::<$k, $v> as fn(Vec<($k, $v)>) -> BTreeMap<$k, $v>);
        let v: Vec<($k, $v)> = Vec::with_capacity(black_box($n) & 1);
        $acc += g(v).len();
    )*};
}

macro_rules! dqs {
    ($acc:ident, $n:ident; $($t:ty),* $(,)?) => {$(
        black_box(dq_ext_cloned::<$t> as fn(&mut VecDeque<$t>, &[$t]));
        black_box(dq_ext_copied::<$t> as fn(&mut VecDeque<$t>, &[$t]));
        black_box(dq_ext_vec::<$t> as fn(&mut VecDeque<$t>, Vec<$t>));
        $acc ^= $n;
    )*};
}

pub fn run_all(n: usize) -> usize {
    let mut acc = 0usize;
    fis!(acc, n;
        (&'static [u8], [u64; 3]), (&'static str, [u64; 3]), (Box<str>, [u64; 3]),
        (i64, [u64; 16]),
        ((), [u64; 8]), ((), [u8; 64]),
        (i32, [u32; 5]),
        ((u64, bool), [u64; 3]),
        ([u8; 16], [u8; 8]), ([u8; 16], u64),
        (u64, f64),
        ([u8; 20], [u8; 188]),
        ((), [u64; 34]), ((), [u8; 272]),
        ([u8; 20], ([u8; 20], u8)), ([u8; 20], [u8; 21]),
        (i32, [u32; 9]),
        ((), [u64; 5]), ((), [u8; 40]),
        (std::net::IpAddr, [u8; 15]),
    );
    dqs!(acc, n; u32, i32, f32, [u8; 4], [u16; 2], char, u64, f64);
    acc
}
