use alloy_consensus::{Signed, TxEip1559, TxEip2930, TxEip4844, TxEip7702, TxLegacy};
use std::hint::black_box;
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
use alloy_consensus::transaction::RlpEcdsaEncodableTx;
fn main() {
    black_box(Signed::<TxLegacy>::into_parts as fn(_) -> _);
    black_box(TxEip1559::tx_hash as fn(_, _) -> _);
    black_box(TxEip2930::tx_hash as fn(_, _) -> _);
    black_box(TxEip4844::tx_hash as fn(_, _) -> _);
    black_box(TxEip7702::tx_hash as fn(_, _) -> _);

    black_box(Signed::<TxEip2930>::into_parts as fn(_) -> _);
    black_box(Signed::<TxEip1559>::into_parts as fn(_) -> _);
    black_box(Signed::<TxEip4844>::into_parts as fn(_) -> _);
    black_box(Signed::<TxEip7702>::into_parts as fn(_) -> _);
}
