//! Probe for alloy-chains NamedChain::from_chain_id (the EIP-155 chain ID table of the node).
//! Compiled for static comparison with node #115 only; it is never run.
use alloy_chains::NamedChain;

#[global_allocator]
static GLOBAL_ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn main() {
    let lookup: fn(u64) -> Option<NamedChain> = NamedChain::from_chain_id;
    let arguments: Vec<String> = std::env::args().collect();
    std::hint::black_box((std::hint::black_box(lookup)(arguments.len() as u64), &GLOBAL_ALLOCATOR));
}
