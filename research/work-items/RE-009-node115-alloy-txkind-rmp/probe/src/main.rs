use alloy_primitives::{Address, TxKind, U256};
use serde::Serialize;
use std::hint::black_box;
use tikv_jemallocator::Jemalloc;

#[global_allocator]
static GLOBAL: Jemalloc = Jemalloc;

#[derive(Serialize)]
pub struct Legacy {
    pub nonce: u64,
    pub gas_price: u128,
    pub to: TxKind,
    pub value: U256,
}
#[derive(Serialize)]
pub struct Eip2930 {
    pub chain_id: u64,
    pub to: TxKind,
    pub nonce: u64,
}
#[derive(Serialize)]
pub struct Other {
    pub to: TxKind,
    pub from: Address,
    pub a1: Address,
    pub a2: Address,
    pub a3: Address,
}
#[derive(Serialize)]
pub struct Addrs {
    pub b0: Address,
    pub b1: Address,
    pub b2: Address,
    pub b3: Address,
    pub b4: Address,
    pub b5: Address,
    pub b6: Address,
    pub b7: Address,
    pub b8: Address,
}

#[inline(never)]
fn w<T: Serialize>(v: &T) -> Vec<u8> {
    rmp_serde::to_vec(v).unwrap_or_default()
}

fn main() {
    let a = Address::repeat_byte(black_box(7));
    let k = if black_box(1) == 1 { TxKind::Call(a) } else { TxKind::Create };
    let l = Legacy { nonce: 1, gas_price: 2, to: k, value: U256::from(3) };
    let e = Eip2930 { chain_id: 1, to: k, nonce: 2 };
    let o = Other { to: k, from: a, a1: a, a2: a, a3: a };
    let b = Addrs { b0: a, b1: a, b2: a, b3: a, b4: a, b5: a, b6: a, b7: a, b8: a };
    println!("{}", black_box(w(&b)).len());
    println!("{:?} {:?} {:?}", black_box(w(&l)).len(), black_box(w(&e)).len(), black_box(w(&o)).len());
}
