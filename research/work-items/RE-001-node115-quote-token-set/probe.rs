#![allow(dead_code, unused_imports)]
use std::collections::BTreeSet;
use vote_ordering::action::{Address, VoteGlobalAction as V};
mod l1_map;
use l1_map::L1Map;
type Key = u64;
#[repr(C)]
pub struct Row {
    prefix: [u64; 9],
    a: Address,
    b: Address,
    tail: [u64; 6],
}
#[inline(never)]
pub fn ids(m: &L1Map<Key, Row>, who: Address) -> BTreeSet<Key> {
    m.iter()
        .filter_map(move |(k, v)| {
            let a = v.a;
            let b = v.b;
            if who == a {
                Some(*k)
            } else if who == b {
                Some(*k)
            } else {
                None
            }
        })
        .collect()
}
fn main() {
    std::hint::black_box(<[V]>::sort as *const ());
    std::hint::black_box(<[Key]>::sort as *const ());
    std::hint::black_box(Vec::<u32>::reserve as *const ());
    std::hint::black_box(ids as *const ());
    vote_ordering::keep();
}
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
