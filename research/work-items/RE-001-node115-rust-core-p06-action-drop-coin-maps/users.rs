//! Build device, not a claim about the node: outside users of library code that Action's drop glue shares, and weight for
//! the library modules that have to stay codegen units of their own.
use std::collections::{BTreeMap, VecDeque};
use std::hint::black_box;

/// Consumes a map: a second user of its owned iterator, not of `BTreeMap::drop`.
#[inline(never)]
pub fn rows<K, V>(m: BTreeMap<K, V>) -> Vec<(K, V)> {
    m.into_iter().collect()
}

/// Drops a map: a second user of `BTreeMap::drop`.
pub fn dispose<K, V>(m: BTreeMap<K, V>, f: fn(u64) -> u64) -> u64 {
    let t = f(1);
    drop(m);
    t
}

/// Weight for `alloc::vec`.
pub fn vec<const K: usize>(v: &mut Vec<[u8; K]>, x: [u8; K]) -> usize {
    v.insert(1, x);
    v.retain(|y| y[0] != 7);
    v.remove(0);
    v.len()
}

/// Weight for `alloc::collections::vec_deque`.
pub fn deque<const K: usize>(v: &mut VecDeque<[u8; K]>, x: [u8; K]) -> usize {
    v.push_back(x);
    v.insert(1, x);
    v.retain(|y| y[0] != 7);
    v.len()
}

macro_rules! weigh {
    ($f:ident $($k:literal)*) => { $(black_box($f::<$k> as fn(_, _) -> _);)* };
}

pub fn weight() {
    #[rustfmt::skip]
    weigh!(vec 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22 23 24 25 26 27 28 29 30 31 32 33 34 35 36 37 38 39 40 41 42 43 44 45 46 47 48 49 50 51 52 53 54 55 56 57 58 59 60 61 62 63 64 65 66 67 68 69 70 71 72 73 74 75 76 77 78 79 80);
    #[rustfmt::skip]
    weigh!(deque 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22 23 24 25 26 27 28 29 30 31 32 33 34 35 36 37 38 39 40 41 42 43 44 45 46 47 48 49 50 51 52 53 54 55 56 57 58 59 60);
}
