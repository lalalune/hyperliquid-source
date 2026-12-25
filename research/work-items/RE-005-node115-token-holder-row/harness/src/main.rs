//! Driver: keeps the scan alive for the linker. It is compiled, never run.
use indexmap::IndexMap;
use ledger::*;
use std::collections::BTreeSet;
use std::hint::black_box;

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
mod scans;

fn main() {
    black_box(push_holder as fn(_, _));
    let set: BTreeSet<User> = black_box(BTreeSet::new());
    let chain = black_box(Chain { head: [0; 30], staking: Staking([0; 8]) });
    black_box(scans::holders(&black_box(IndexMap::new()), &set, black_box(1), black_box(None), &chain, black_box(3)));
}
