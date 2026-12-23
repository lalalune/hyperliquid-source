//! One row type per build (`--cfg row="..."`): vectors collected from the ring of a ring-or-tree map. Compiled, never run.
#![allow(dead_code)]
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
mod l1_map;
use l1_map::L1Map;
use std::collections::{BTreeMap, VecDeque, vec_deque};
use std::hint::black_box as b;
type A20 = [u8; 20];
/// A field X at word offset A, with Z words after it.
#[repr(C)]
pub struct P<const A: usize, X, const Z: usize>([u64; A], X, [u64; Z]);

macro_rules! rows { ($($n:literal: $k:ty, $v:ty;)*) => { $(#[cfg(row = $n)] type K = $k; #[cfg(row = $n)] type V = $v;)* } }
rows! {
    "a20_vu64": A20, Vec<u64>;
    "str_a20": String, A20;
    "a20_str": A20, String;
    "u32_vu64": u32, Vec<u64>;
    "v24_128": A20, P<2, Vec<[u64; 3]>, 8>;
    "u64_l96v": u64, P<0, L1Map<A20, (Vec<u64>, [u64; 6])>, 5>;
    "a20_u16": A20, [u8; 2];
}
type Row = (K, V);
type Iter = vec_deque::IntoIter<Row>;

#[cfg(rows)]
mod rows {
    use super::*;
    /// The compared function: the collector itself, or this caller with the collector inlined.
    pub fn rows(d: VecDeque<Row>) -> Vec<Row> { d.into_iter().collect() }
    pub fn keep() { b(rows as *const ()); }
}
/// Extra users of the library code behind the collector, one module and one switch each. They only decide what is inlined.
macro_rules! extra { ($($c:ident $m:ident |$a:ident: $t:ty| $e:expr;)*) => {
    $(#[cfg($c)]
    mod $m {
        use super::*;
        #[inline(never)]
        pub fn run($a: $t) { b(stringify!($c)); $e; }
        pub fn keep() { b(run as *const ()); }
    })*
    fn extras() { $(#[cfg($c)] $m::keep();)* }
} }
extra! {
    keys xkeys |d: Iter| b(d.map(|x| x.0).collect::<Vec<K>>());
    vals xvals |d: Iter| b(d.map(|x| x.1).collect::<Vec<V>>());
    diter xditer |d: Iter| drop(d);
    back xback |d: BTreeMap<K, V>| b(d.into_iter().collect::<VecDeque<Row>>());
}
/// Vectors of other alignments: the shared allocation helper keeps its layout argument.
#[cfg(caps)]
mod caps {
    pub fn sized(n: usize) -> (Vec<u8>, Vec<u16>, Vec<u32>, Vec<u128>) {
        (Vec::with_capacity(n), Vec::with_capacity(n + 1), Vec::with_capacity(n + 2), Vec::with_capacity(n + 3))
    }
    pub fn keep() { super::b(sized as *const ()); }
}
/// Vectors of other elements: the shared reserve helper keeps its size and alignment arguments.
#[cfg(other)]
mod other {
    use super::*;
    pub fn other_tree(d: BTreeMap<u32, [u32; 5]>) -> Vec<(u32, [u32; 5])> { d.into_iter().collect() }
    pub fn other_words(d: &[u32]) -> Vec<u32> { d.iter().map(|x| x ^ 5).filter(|x| *x != 9).collect() }
    pub fn keep() { b(other_tree as *const ()); b(other_words as *const ()); }
}

fn main() {
    extras();
    #[cfg(rows)]
    rows::keep();
    #[cfg(caps)]
    caps::keep();
    #[cfg(other)]
    other::keep();
}
