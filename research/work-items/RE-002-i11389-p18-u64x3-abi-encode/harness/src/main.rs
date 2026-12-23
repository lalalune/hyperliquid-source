#![forbid(unsafe_code)]
//! <(u64, u64, u64) as ethers_core::abi::AbiEncode>::encode, kept out of line by taking its address.
use ethers_core::abi::AbiEncode;
use tikv_jemallocator::Jemalloc;

#[global_allocator]
static GLOBAL: Jemalloc = Jemalloc;

fn main() {
    let f: fn((u64, u64, u64)) -> Vec<u8> = <(u64, u64, u64) as AbiEncode>::encode;
    let f = core::hint::black_box(f);
    let out = f(core::hint::black_box((1, 2, 3)));
    assert_eq!(out.len(), 96);
}
