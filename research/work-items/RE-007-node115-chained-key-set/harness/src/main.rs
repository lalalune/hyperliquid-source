// SPDX-License-Identifier: MIT
#![forbid(unsafe_code)]
//! Set of the keys of two maps (node #115, risk). Compiled for comparison only, never executed.
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
mod l1_map;
use l1_map::L1Map;
use std::collections::BTreeSet;
use std::hint::black_box;

pub type Row = [u64; 8];

/// All keys of both maps; the collector is 0x3dc77c0 (called by 0x451e590).
#[inline(never)]
pub fn all_keys(a: &L1Map<u64, Row>, b: &L1Map<u64, Row>) -> BTreeSet<u64> { a.keys().chain(b.keys()).copied().collect() }
/// Build device: second user of the size hint of the same iterator.
#[inline(never)]
pub fn hint_keys(a: &L1Map<u64, Row>, b: &L1Map<u64, Row>) -> usize { a.keys().chain(b.keys()).copied().size_hint().0 }

fn main() {
    let map = black_box(L1Map::Large(Default::default()));
    black_box(all_keys(&map, &map));
    black_box(hint_keys(&map, &map));
}
