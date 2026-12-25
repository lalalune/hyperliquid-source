//! No node code. Other users of the library's tree iterator, adapters and vector growth, as a large crate has them. With 4 codegen units
//! they decide which units the compiler merges, and so whether the tree step is inlined into the collector before or after the
//! link-time import. That is the only thing this file is for.
use std::collections::BTreeMap;
use std::hint::black_box;

macro_rules! walk {
    ($($t:ident $f:ident $n:literal;)*) => { $(
        pub struct $t(pub [u64; $n]);
        pub fn $f(m: &BTreeMap<usize, $t>) -> usize {
            let mut s = 0usize;
            for (k, v) in m {
                s ^= black_box(*k) ^ v.0[0] as usize;
            }
            s
        }
    )* };
}
macro_rules! search {
    ($($f:ident $n:literal $min:literal;)*) => { $(
        pub fn $f(v: &[u64]) -> Option<[u64; $n]> {
            v.iter().map(|x| [black_box(*x); $n]).find_map(|a| if a[0] > $min { Some(a) } else { None })
        }
    )* };
}
walk! { A0 a0 2; A1 a1 3; A2 a2 4; A3 a3 5; }
search! { c0 2 0; c1 3 1; c2 4 2; c3 5 3; }

pub fn r0(v: &mut Vec<u32>, n: usize) {
    v.reserve(n)
}
pub fn r1(v: &mut Vec<u128>, n: usize) {
    v.reserve(black_box(n));
    v.push(1)
}
pub fn keep() {
    black_box(a0 as *const ());
    black_box(a1 as *const ());
    black_box(a2 as *const ());
    black_box(a3 as *const ());
    black_box(c0 as *const ());
    black_box(c1 as *const ());
    black_box(c2 as *const ());
    black_box(c3 as *const ());
    black_box(r0 as *const ());
    black_box(r1 as *const ());
}
