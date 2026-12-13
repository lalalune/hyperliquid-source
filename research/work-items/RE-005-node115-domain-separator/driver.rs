//! Minimal offline consumer for the locked ThinLTO objects.
use ethers_core::types::transaction::eip712::EIP712Domain;
use std::hint::black_box;
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
fn main() {
    let d: EIP712Domain = black_box(Default::default());
    black_box(d.separator());
}
