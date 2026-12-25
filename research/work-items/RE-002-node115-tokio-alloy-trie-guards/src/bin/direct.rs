use alloy_trie::{proof::ProofNodes, HashBuilder};
use std::hint::black_box;

#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn main() {
    black_box(ProofNodes::insert as fn(_, _, _) -> _);
    black_box(<HashBuilder>::add_leaf as fn(_, _, _));
}
