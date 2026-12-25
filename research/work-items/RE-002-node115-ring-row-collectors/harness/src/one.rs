//! One row type per build (`--cfg row="..."`): a ring that is promoted to a tree and back. Compiled, never run.
#![allow(dead_code)]
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
use std::collections::{BTreeMap, VecDeque};
use std::hint::black_box as b;
use std::mem::take;
type A20 = [u8; 20];
/// Ring or tree map: the layout and drop glue of the node's `L1Map`.
pub enum L1<K, V> { Ring(VecDeque<(K, V)>), Tree(BTreeMap<K, V>) }

macro_rules! rows { ($($n:literal: $k:ty, $v:ty;)*) => { $(#[cfg(row = $n)] type K = $k; #[cfg(row = $n)] type V = $v;)* } }
rows! {
    "u64_vu64": u64, Vec<u64>;
    "a20_bt": A20, BTreeMap<u64, u64>;
    "a20_ss112": A20, (String, String, [u64; 5]);
}

#[inline(never)]
pub fn record(m: &mut L1<K, V>, k: K, v: V) where K: Ord {
    if let L1::Tree(t) = m && t.len() < 32 {
        *m = L1::Ring(take(t).into_iter().collect());
    }
    if let L1::Ring(r) = m && r.len() >= 64 {
        *m = L1::Tree(take(r).into_iter().collect());
    }
    match m {
        L1::Ring(r) => { let at = r.partition_point(|x| x.0 < k); r.insert(at, (k, v)) }
        L1::Tree(t) => { t.insert(k, v); }
    }
}
#[inline(never)]
pub fn promote(d: VecDeque<(K, V)>) -> BTreeMap<K, V> { d.into_iter().collect() }
#[inline(never)]
pub fn demote(d: BTreeMap<K, V>) -> VecDeque<(K, V)> { d.into_iter().collect() }

/// Other users of the vector code, so that the shared reserve helper keeps its size and alignment arguments.
mod other {
    use super::*;
    #[inline(never)]
    pub fn other_tree(d: BTreeMap<u32, [u32; 5]>) -> Vec<(u32, [u32; 5])> { d.into_iter().collect() }
    #[inline(never)]
    pub fn other_words(d: &[u32]) -> Vec<u32> { d.iter().map(|x| x ^ 5).filter(|x| *x != 9).collect() }
    /// Vectors of other alignments: the shared allocation helper keeps its layout argument.
    #[cfg(caps)]
    pub fn sized(n: usize) -> (Vec<u8>, Vec<u16>, Vec<u32>, Vec<u128>) {
        (Vec::with_capacity(n), Vec::with_capacity(n + 1), Vec::with_capacity(n + 2), Vec::with_capacity(n + 3))
    }
}

fn main() {
    #[cfg(not(norec))]
    b(record as fn(_, _, _));
    b(promote as fn(_) -> _);
    #[cfg(not(nodem))]
    b(demote as fn(_) -> _);
    #[cfg(rows)]
    b((|d| d.into_iter().collect()) as fn(VecDeque<(K, V)>) -> Vec<(K, V)>);
    #[cfg(caps)]
    b(other::sized as fn(_) -> _);
    b(other::other_tree as fn(_) -> _);
    b(other::other_words as fn(_) -> _);
}
