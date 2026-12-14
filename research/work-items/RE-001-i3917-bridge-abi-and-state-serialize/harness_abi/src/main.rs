#![forbid(unsafe_code)]
use ethers_core::abi::AbiEncode;
use ethers_core::types::{Address, H256, U256};
use tikv_jemallocator::Jemalloc;

#[global_allocator]
static GLOBAL: Jemalloc = Jemalloc;

#[inline(never)]
fn pin<T: AbiEncode>() {
    let f: fn(T) -> Vec<u8> = <T as AbiEncode>::encode;
    core::hint::black_box(f);
}

fn main() {
    pin::<(String, u64, u64)>();
    pin::<(String, Vec<H256>, u64)>();
    pin::<(String, (Address,), bool, u64)>();
    pin::<(String, U256, Vec<Address>, Vec<Address>, Vec<U256>)>();
    pin::<(String, Address, Address, u64, u64)>();
    pin::<(String, U256, Vec<Address>, Vec<Address>, Vec<U256>, u64)>();
    pin::<(Address, H256)>();
    pin::<(Vec<H256>, u64)>();
}
