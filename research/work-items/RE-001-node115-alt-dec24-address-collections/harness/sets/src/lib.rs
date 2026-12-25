//! A set of addresses collected from an array.
use address::Address;
use std::{collections::{BTreeMap, BTreeSet}, hint::black_box};

pub fn all(a: Address, b: Address) {
    black_box([a, b].into_iter().collect::<BTreeSet<Address>>());
}

/// Not compared: more code in the units of the map, its nodes and `Vec`, so that the units of `BTreeSet` and the short
/// sort are the smallest and share one.
pub fn other(n: u64) {
    fn fill<T: Copy + Ord>(x: T, n: u64) {
        let mut m = BTreeMap::new();
        let mut v = Vec::new();
        for i in 0..n {
            m.insert((x, i), i);
            v.push((x, i));
        }
        for (r, i) in v.clone().into_iter().zip(m) {
            black_box((r, i));
        }
        black_box(v);
    }
    fill(1u16, n);
    fill([1u32; 3], n);
    fill([1u64; 5], n);
}
