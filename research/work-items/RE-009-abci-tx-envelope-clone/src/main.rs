//! Two users of `EthereumTxEnvelope<TxEip4844>::clone`; the clone itself is alloy-consensus 2.1.1's derive.
//! They are only kept alive as function pointers and never run on real data.
use alloy_consensus::{EthereumTxEnvelope, TxEip4844};
use std::hint::black_box;

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

type Envelope = EthereumTxEnvelope<TxEip4844>;

#[inline(never)]
pub fn two(x: &Envelope, y: &Envelope) -> (Envelope, Envelope) {
    (x.clone(), y.clone())
}

#[inline(never)]
pub fn opt(x: &Option<Envelope>) -> Option<Envelope> {
    x.clone()
}

fn main() {
    black_box(two as fn(&Envelope, &Envelope) -> (Envelope, Envelope));
    black_box(opt as fn(&Option<Envelope>) -> Option<Envelope>);
}
