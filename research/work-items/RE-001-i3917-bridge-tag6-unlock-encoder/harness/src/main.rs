#![forbid(unsafe_code)]
use ethers_core::abi::{AbiEncode, Tokenize};
use ethers_core::types::{Address, H256, U256};
use tikv_jemallocator::Jemalloc;

#[global_allocator]
static GLOBAL: Jemalloc = Jemalloc;

#[inline(never)]
fn pin<T: AbiEncode>() {
    let f: fn(T) -> Vec<u8> = <T as AbiEncode>::encode;
    core::hint::black_box(f);
}

type T6 = (String, U256, Vec<Address>, Vec<Address>, Vec<U256>, u64);
#[inline(never)]
pub fn v_a(t: T6) -> Vec<u8> {
    (t.0, t.1, t.2, t.3, t.4, U256::from(t.5)).encode()
}
#[inline(never)]
pub fn v_b(t: T6) -> Vec<u8> {
    let n = U256::from(t.5);
    (t.0, t.1, t.2, t.3, t.4, n).encode()
}
#[inline(never)]
pub fn v_c(t: T6) -> Vec<u8> {
    ethers_core::abi::encode(&(t.0, t.1, t.2, t.3, t.4, U256::from(t.5)).into_tokens())
}
fn main() {
    core::hint::black_box(v_a as fn(T6) -> Vec<u8>);
    core::hint::black_box(v_b as fn(T6) -> Vec<u8>);
    core::hint::black_box(v_c as fn(T6) -> Vec<u8>);
    pin::<(String, u64, u64)>();
    pin::<(String, Vec<H256>, u64)>();
    pin::<(String, (Address,), bool, u64)>();
    pin::<(String, U256, Vec<Address>, Vec<Address>, Vec<U256>)>();
    pin::<(String, Address, Address, u64, u64)>();
    pin::<(String, U256, Vec<Address>, Vec<Address>, Vec<U256>, u64)>();
    pin::<(Address, H256)>();
    pin::<(Vec<H256>, u64)>();
}
