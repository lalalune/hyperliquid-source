#![forbid(unsafe_code)]
#![allow(dead_code, unused_imports)]
//! nearfix round 5 (context b): a copy of rsc4_btbulk_b plus extra instantiations at the end of run_all.
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::hint::black_box;
use std::cmp::Reverse;
use std::num::NonZero;
#[cold] #[inline(never)] fn coldmark() { black_box(()); }
#[inline(never)] pub fn coldbr<T: Clone>(a: &T, n: usize) -> Option<T> { if n == 7 { coldmark(); Some(a.clone()) } else { None } }
#[inline(never)] pub fn cl<T: Clone>(a: &T) -> T { a.clone() }
fn dq<T: Clone>(n: usize) -> usize { let d: VecDeque<T> = black_box(VecDeque::new()); let e = cl(&d); let k = e.len() + n; black_box(e); k }
fn vv<T: Clone>(n: usize) -> usize { let d: Vec<T> = black_box(Vec::new()); let e = cl(&d); let k = e.len() + n; black_box(e); k }
fn cb<T: Clone>(t: T, n: usize) -> usize { let x = coldbr(&t, n); let k = x.is_some() as usize; black_box(x); black_box(t); k }
macro_rules! both { ($n:ident, $($t:ty),*) => { $( $n += dq::<$t>($n); $n += vv::<$t>($n); )* } }
pub fn run_all(mut n: usize) -> usize {
    both!(n, ([u8; 20], BTreeSet<[u8; 4]>), ([u8; 20], BTreeMap<[u8; 4], ()>), ([u8; 20], BTreeSet<[u8; 8]>), ([u8; 20], BTreeMap<[u8; 8], ()>),
        (u64, BTreeSet<[u8; 20]>), ([u8; 8], BTreeSet<[u8; 20]>), (u64, BTreeMap<[u8; 20], ()>),
        ([u8; 20], BTreeSet<[u8; 20]>, u64), ([u8; 20], u64, BTreeSet<[u8; 20]>), (u64, [u8; 20], BTreeSet<[u8; 20]>),
        ([u8; 20], BTreeMap<[u8; 20], ()>, u64), ([u8; 20], u32, BTreeSet<[u8; 4]>), ([u8; 16], u32, BTreeSet<[u8; 4]>),
        ([u8; 20], BTreeSet<[u8; 20]>), (NonZero<u64>, BTreeSet<[u8; 20]>), ([u32; 5], BTreeSet<[u8; 4]>), ([u32; 5], BTreeSet<[u8; 8]>),
        (BTreeSet<[u8; 20]>, BTreeSet<[u8; 4]>), (BTreeSet<[u8; 8]>, BTreeSet<[u8; 8]>), ([u8; 32], BTreeSet<[u8; 20]>));
    n += cb(BTreeSet::<[u8; 4]>::new(), n);
    n += cb(BTreeSet::<(u64, u64)>::new(), n);
    n += cb((BTreeSet::<[u8; 20]>::new(), BTreeSet::<[u8; 4]>::new()), n);
    n += cb((BTreeSet::<[u8; 8]>::new(), BTreeSet::<[u8; 8]>::new()), n);
    n += cb(Reverse(Err::<VecDeque<(String, bool)>, BTreeMap<String, bool>>(BTreeMap::new())), n);
    n += cb(Reverse(Err::<BTreeMap<String, bool>, VecDeque<(String, bool)>>(VecDeque::new())), n);
    n += cb(Reverse(Err::<BTreeMap<String, usize>, VecDeque<(String, usize)>>(VecDeque::new())), n);
    n += cb(Some(Err::<BTreeMap<String, bool>, VecDeque<(String, bool)>>(VecDeque::new())), n);
    n += cb(Reverse(Ok::<VecDeque<([u8; 20], bool)>, BTreeMap<[u8; 32], bool>>(VecDeque::new())), n);
    n += cb(Reverse(Err::<VecDeque<(String, usize)>, BTreeMap<String, usize>>(BTreeMap::new())), n);
    n += cb(Reverse(Err::<VecDeque<(String, char)>, BTreeMap<String, char>>(BTreeMap::new())), n);
    n += cb(Reverse(Ok::<VecDeque<([u8; 20], bool)>, BTreeMap<[u8; 20], bool>>(VecDeque::new())), n);
    n += cb(Reverse(Ok::<VecDeque<([u8; 20], bool)>, BTreeMap<[u32; 5], [u8; 1]>>(VecDeque::new())), n);
    n += cb(Reverse(Ok::<VecDeque<([u8; 32], bool)>, BTreeMap<[u32; 5], [u8; 1]>>(VecDeque::new())), n);
    n += cb(Reverse(Ok::<VecDeque<([u8; 32], bool)>, BTreeMap<[u8; 32], bool>>(VecDeque::new())), n);
    n += cb(Reverse(Ok::<VecDeque<(String, String)>, BTreeMap<String, String>>(VecDeque::new())), n);
    n += cb(Reverse(Ok::<VecDeque<(NonZero<u64>, bool)>, BTreeMap<[u64; 1], [u8; 1]>>(VecDeque::new())), n);
    n += cb(Reverse(Ok::<VecDeque<(u64, bool)>, BTreeMap<u64, bool>>(VecDeque::new())), n);
    n += cb(BTreeSet::<char>::new(), n);
    n += cb(BTreeMap::<char, ()>::new(), n);
    n += dq::<([u8; 20], BTreeSet<char>)>(n);
    n += vv::<([u8; 20], BTreeSet<char>)>(n);
    n += dq::<([u8; 20], BTreeMap<char, ()>)>(n);
    n += vv::<([u8; 20], BTreeMap<char, ()>)>(n);
    n
}
