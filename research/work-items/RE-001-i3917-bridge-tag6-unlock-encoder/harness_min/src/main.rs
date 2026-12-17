#![forbid(unsafe_code)]
use ethers_core::abi::AbiEncode;
use ethers_core::types::{Address, U256};
use tikv_jemallocator::Jemalloc;

#[global_allocator]
static GLOBAL: Jemalloc = Jemalloc;

type Unlock = (String, U256, Vec<Address>, Vec<Address>, Vec<U256>, u64);

fn main() {
    let f: fn(Unlock) -> Vec<u8> = <Unlock as AbiEncode>::encode;
    core::hint::black_box(f);
}
