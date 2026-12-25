//! TxEip4844 SignableTransaction::signature_hash of alloy-consensus 2.1.1.
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
use alloy_consensus::{SignableTransaction, TxEip4844};
use std::hint::black_box;


fn main() {
    let t: &TxEip4844 = black_box(Box::leak(Box::new(black_box(None::<TxEip4844>).unwrap())));
    let f: fn(&TxEip4844) -> alloy_primitives::B256 = <TxEip4844 as SignableTransaction<alloy_primitives::Signature>>::signature_hash;
    black_box(black_box(f)(t));
    let v: Vec<u8> = black_box(vec![1u8; 9]);
    black_box(alloy_primitives::keccak256(v));
    let w: Vec<u8> = black_box(vec![2u8; 9]);
    black_box(alloy_primitives::keccak256(w));
}
