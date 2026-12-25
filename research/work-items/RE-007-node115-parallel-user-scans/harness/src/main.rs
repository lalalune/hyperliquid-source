//! Parallel scans over the users of the spot and perp states.
#![allow(dead_code)]
use indexmap::IndexMap;
use ledger::*;
use std::collections::BTreeSet;
use std::hint::black_box;

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
mod reader;
mod scans;

fn main() {
    black_box((push_holder as fn(_, _), push_row as fn(_, _)));
    let set: BTreeSet<User> = black_box(BTreeSet::new());
    let chain = black_box(Chain { head: [0; 30], staking: Staking([0; 8]) });
    black_box(scans::holders(&black_box(IndexMap::new()), &set, black_box(1), black_box(None), &chain, black_box(3)));
    black_box(scans::perp_rows(&black_box(IndexMap::new()), black_box(scans::Filter { users: BTreeSet::new(), all: true }), black_box(Time([1, 2, 3])), &black_box(4), &black_box(5)));
}
