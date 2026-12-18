//! Retain the public Alloy RPC constructor without executing it. MIT.
use alloy_consensus::{
    transaction::{Recovered, TransactionInfo},
    TxEnvelope,
};
use alloy_rpc_types_eth::Transaction;

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

const _: () = {
    assert!(size_of::<Recovered<TxEnvelope>>() == 432);
    assert!(size_of::<TransactionInfo>() == 136);
    assert!(size_of::<Transaction<TxEnvelope>>() == 560);
};

fn main() {
    std::hint::black_box(Transaction::<TxEnvelope>::from_transaction as *const ());
}
