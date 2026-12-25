// SPDX-License-Identifier: MIT
//! Build devices, not claims about the node: two more users of the map iterators and three fillers. They keep the tree
//! iterator a function of its own and separate the codegen units as in the node (found with `hlm search`).
use crate::{l1_map::L1Map, reserves::Row};
use std::{collections::BTreeMap, hint::black_box};

pub mod tree {
    use super::*;
    pub fn last_above(m: &BTreeMap<u64, Row>, min: u64) -> Option<u64> {
        let mut last = None;
        for (k, r) in m {
            if r.c > min {
                last = Some(*k);
            }
        }
        last
    }
}
pub mod map {
    use super::*;
    pub fn count(m: &L1Map<u64, Row>) -> usize {
        let mut n = 0;
        for (_, r) in m.iter() {
            if black_box(r.c) == 5 {
                n += 1;
            }
        }
        n
    }
}
pub mod f0 {
    pub fn fill(x: u64) {
        x10! { x10! { x10! { std::hint::black_box(x); } } }
    }
}
pub mod f2 {
    pub fn fill(x: u64) {
        x10! { x10! { x10! { std::hint::black_box(x); std::hint::black_box(x); std::hint::black_box(x); } } }
    }
}

pub fn keep() {
    black_box(tree::last_above as fn(&BTreeMap<u64, Row>, u64) -> Option<u64>);
    black_box(map::count as fn(&L1Map<u64, Row>) -> usize);
    black_box(f0::fill as fn(u64));
    black_box(f2::fill as fn(u64));
}
