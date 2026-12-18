#![allow(unused_imports)]
use std::collections::BTreeSet;
use vote_ordering::action::Address;
use vote_ordering::action::VoteGlobalAction as V;
#[inline(never)]
pub fn ids(input: BTreeSet<Address>, exclude: &BTreeSet<Address>) -> BTreeSet<Address> {
    input.into_iter().filter(|k| !exclude.contains(k)).collect()
}
fn main() {
    std::hint::black_box(<[V]>::sort as *const ());
    std::hint::black_box(<[Address]>::sort as *const ());
    std::hint::black_box(Vec::<u64>::reserve as *const ());
    std::hint::black_box(ids as *const ());
    vote_ordering::keep();
}
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
