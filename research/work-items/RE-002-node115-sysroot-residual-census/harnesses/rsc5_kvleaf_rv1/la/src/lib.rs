#![forbid(unsafe_code)]
#![allow(dead_code)]
//! kvleaf reviewer probe 1 (a, codegen-units 4): VecDeque and Vec clones of ([u8; 20], BTreeSet<K16>) and
//! ([u8; 20], BTreeMap<K16, ()>) for 16-byte keys ([u64; 2], (u64, u64), [u8; 16]) through rsc5_nearfix_rq's
//! #[inline(never)] clone helper, plus <T as Clone>::clone fn pointers for (BTreeSet<K48>, u64) and
//! ([u8; 8] | [u32; 2], BTreeSet<K48>) tuples. The tuple clones and crate hl_kvr1_b are inlining context:
//! a build without them did not reproduce the fold bodies.
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::hint::black_box;
#[inline(never)] pub fn cl<T: Clone>(a: &T) -> T { a.clone() }
fn dq<T: Clone>(n: usize) -> usize { let d: VecDeque<T> = black_box(VecDeque::new()); let e = cl(&d); let k = e.len() + n; black_box(e); k }
fn vv<T: Clone>(n: usize) -> usize { let d: Vec<T> = black_box(Vec::new()); let e = cl(&d); let k = e.len() + n; black_box(e); k }
fn tc<T: Clone + 'static>() { black_box(<T as Clone>::clone as fn(&T) -> T); }
macro_rules! both { ($n:ident, $($t:ty),*) => { $( $n += dq::<$t>($n); $n += vv::<$t>($n); )* } }
pub fn run_all(mut n: usize) -> usize {
    both!(n, ([u8; 20], BTreeSet<[u64; 2]>), ([u8; 20], BTreeMap<[u64; 2], ()>), ([u8; 20], BTreeSet<(u64, u64)>),
        ([u8; 20], BTreeMap<(u64, u64), ()>), ([u8; 20], BTreeSet<[u8; 16]>), ([u8; 20], BTreeMap<[u8; 16], ()>));
    tc::<(BTreeSet<[u8; 48]>, u64)>();
    tc::<(BTreeSet<[u64; 6]>, u64)>();
    tc::<([u8; 8], BTreeSet<([u8; 48],)>)>();
    tc::<([u32; 2], BTreeSet<([u64; 6],)>)>();
    tc::<([u8; 8], BTreeSet<[u64; 6]>)>();
    n
}
