//! Drop of a vec::IntoIter over (B256, alloy_genesis::GenesisAccount) (184-byte elements), compared with node 115
//! 0x5bd5080. The harness only gives the published-crate types a caller. Static analysis only; never run. MIT.
use alloy_genesis::GenesisAccount;
use alloy_primitives::{Address, B256};
use std::hint::black_box;
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
#[inline(never)]
fn walk(v: Vec<(B256, GenesisAccount)>) {
    for x in v {
        if black_box(x.1.nonce.is_none()) {
            break;
        }
        black_box(x);
    }
}
/// Negative control: with a 20-byte Address key the element is 176 bytes and the drop differs in its stride.
#[inline(never)]
fn walk_address(v: Vec<(Address, GenesisAccount)>) {
    for x in v {
        if black_box(x.1.nonce.is_none()) {
            break;
        }
        black_box(x);
    }
}
fn main() {
    walk(black_box(Vec::new()));
    walk_address(black_box(Vec::new()));
}
