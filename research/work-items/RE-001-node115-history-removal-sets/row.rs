#![allow(unused_imports)]
use std::collections::BTreeSet;
use vote_ordering::action::Address;
use vote_ordering::action::VoteGlobalAction as V;
#[inline(never)]
pub fn ids(input: &[[u64; 4]]) -> BTreeSet<u64> {
    input.iter().map(|r| r[0]).collect()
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
