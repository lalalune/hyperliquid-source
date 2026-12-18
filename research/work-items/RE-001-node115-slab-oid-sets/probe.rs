#![allow(dead_code, unused_imports)]
use std::collections::{BTreeMap, BTreeSet};
use vote_ordering::action::VoteGlobalAction as V;
mod l1_map;
use l1_map::L1Map;
type Row = (BTreeMap<u64, Vec<u64>>, [u64; 24]);
#[repr(C)]
pub struct Slot {
    tag: u32,
    pad: [u8; 236],
    id: u64,
    tail: [u8; 24],
}
#[inline(never)]
pub fn ids(indices: &BTreeSet<usize>, slab: &Vec<Slot>, extra: &L1Map<u64, Row>) -> BTreeSet<u64> {
    indices
        .iter()
        .copied()
        .filter_map(|i| slab.get(i).filter(|r| r.tag != 2).map(|r| r.id))
        .chain(extra.iter().map(|(k, _)| *k))
        .collect()
}
fn main() {
    std::hint::black_box(<[V]>::sort as *const ());
    std::hint::black_box(<[u64]>::sort as *const ());
    std::hint::black_box(Vec::<u32>::reserve as *const ());
    std::hint::black_box(ids as *const ());
    vote_ordering::keep();
}
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
