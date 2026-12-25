//! Driver: keeps the compared function and the second user of the set alive.
use base::chain_ext::{collect, signers, Chain};
use std::hint::black_box;

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn main() {
    black_box(signers(black_box(Chain::Testnet)));
    black_box(signers(black_box(Chain::Mainnet)));
    black_box(collect(black_box(&[])));
}
