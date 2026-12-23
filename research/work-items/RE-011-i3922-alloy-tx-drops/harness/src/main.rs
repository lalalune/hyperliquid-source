use alloy_consensus::{EthereumTxEnvelope, TxEip4844, TxEip4844Variant};
use std::hint::black_box;

#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[inline(never)]
fn d1(v: Vec<EthereumTxEnvelope<TxEip4844>>) { drop(black_box(v)); }
#[inline(never)]
fn d3(v: Option<EthereumTxEnvelope<TxEip4844>>) { drop(black_box(v)); }

#[inline(never)]
fn d5(v: Vec<alloy_rpc_types_eth::Transaction>) { drop(black_box(v)); }
#[inline(never)]
fn d7(v: alloy_network_primitives::BlockTransactions<alloy_rpc_types_eth::Transaction>) { drop(black_box(v)); }
#[inline(never)]
fn d8(v: std::vec::IntoIter<alloy_rpc_types_eth::Transaction>) { drop(black_box(v)); }
#[inline(never)]
fn d9(v: Option<alloy_rpc_types_eth::Transaction>) { drop(black_box(v)); }
fn main() {
    d7(black_box(alloy_network_primitives::BlockTransactions::Hashes(Vec::new()))); d8(black_box(Vec::new().into_iter())); d9(black_box(None));
    d5(black_box(Vec::new()));
    d1(black_box(Vec::new()));
    d3(black_box(None));
}
