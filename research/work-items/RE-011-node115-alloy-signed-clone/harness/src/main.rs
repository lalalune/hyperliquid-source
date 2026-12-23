//! Out-of-line Signed<T>::clone instances of alloy-consensus 1.7.3, as #115 has them.
//!
//! Each Signed<T> clone has two direct callers in #115 (0x22b38a0 and 0x22b32a0, two
//! EthereumTxEnvelope clones), so LLVM keeps it out of line. Taking the address of both envelope
//! clones gives the same two callers here. Vec<AccessListItem>::clone has further callers in #115
//! (0x2a00cbf); taking its address keeps its &Vec argument from being promoted to (ptr, len).
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

use alloy_consensus::{EthereumTxEnvelope, TxEip4844, TxEnvelope};
use alloy_eip2930::AccessListItem;
use std::hint::black_box;

fn main() {
    black_box(<TxEnvelope as Clone>::clone as fn(&_) -> _);
    black_box(<EthereumTxEnvelope<TxEip4844> as Clone>::clone as fn(&_) -> _);
    black_box(<Vec<AccessListItem> as Clone>::clone as fn(&_) -> _);
}
