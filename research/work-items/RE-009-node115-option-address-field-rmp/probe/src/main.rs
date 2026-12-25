use alloy_primitives::{Address, Bytes, U256};
use serde::Serialize;
use std::hint::black_box;
use tikv_jemallocator::Jemalloc;

#[global_allocator]
static GLOBAL: Jemalloc = Jemalloc;

// Stand-in Eip1559 transaction shape: the only TxKind user in the crate.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Eip1559 {
    pub chain_id: u64,
    pub nonce: u64,
    pub gas: u64,
    pub max_fee_per_gas: u128,
    pub max_priority_fee_per_gas: u128,
    pub to: Option<Address>,
    pub value: U256,
    pub input: Bytes,
}
#[inline(never)]
fn w<T: Serialize>(v: &T) -> Vec<u8> {
    rmp_serde::to_vec(v).unwrap_or_default()
}

fn main() {
    let a = Address::repeat_byte(black_box(7));
    let k = if black_box(1) == 1 { Some(a) } else { None };
    let i = Bytes::from(black_box(vec![1u8, 2]));
    let e = Eip1559 { chain_id: 1, nonce: 2, gas: 3, max_fee_per_gas: 4, max_priority_fee_per_gas: 5, to: k, value: U256::from(6), input: i };
    println!("{} {}", black_box(w(&e)).len(), black_box(w(&a)).len());
}
