//! Harness for node #115 0x44e67b0: ethers-core 2.0.14
//! `<([u8; 32], String, u64) as AbiEncode>::encode`, the ABI encoder that
//! 0x36c8a10 calls (its only direct caller) before the GOT calls 0x64e0148 / 0x64e0150.
#![forbid(unsafe_code)]
use ethers_core::abi::AbiEncode;
use tikv_jemallocator::Jemalloc;

#[global_allocator]
static GLOBAL: Jemalloc = Jemalloc;

/// Layout stand-in: 32 bytes, a String and a u64, written as FixedBytes, String, Uint.
pub type Seed = ([u8; 32], String, u64);

fn main() {
    core::hint::black_box(<Seed as AbiEncode>::encode as fn(Seed) -> Vec<u8>);
}
