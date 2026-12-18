#![forbid(unsafe_code)]
use alloy_consensus::{EthereumTxEnvelope, TxEip4844};
use std::hint::black_box;
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
fn main() {
    black_box(std::ptr::drop_in_place::<EthereumTxEnvelope<TxEip4844>> as unsafe fn(*mut _));
    #[cfg(not(inline_payloads))]
    black_box(std::ptr::drop_in_place::<alloy_consensus::TxEip4844> as unsafe fn(*mut _));
    #[cfg(not(inline_payloads))]
    black_box(std::ptr::drop_in_place::<alloy_consensus::TxEip7702> as unsafe fn(*mut _));
}
