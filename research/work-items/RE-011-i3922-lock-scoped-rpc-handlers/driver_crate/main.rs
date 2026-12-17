#![forbid(unsafe_code)]
#![allow(dead_code)]
#[path = "evm_rpc/src/evm_rpc.rs"]
pub mod evm_rpc;

fn main() {
    use std::{collections::BTreeMap, hint::black_box};
    rate::retain_vec();
    rate::retain();
    black_box(evm_rpc::eth_latest_block_number as *const ());
    black_box(evm_rpc::eth_block_number as *const ());
    black_box(evm_rpc::eth_big_block_gas_price as *const ());
    black_box(evm_rpc::eth_gas_price as *const ());
    black_box(evm_rpc::eth_using_big_blocks as *const ());
    black_box(evm_rpc::eth_transaction_count as *const ());
    black_box(evm_rpc::eth_balance as *const ());
    black_box(evm_rpc::eth_get_code as *const ());
    black_box(evm_rpc::eth_get_storage_at as *const ());
    black_box(BTreeMap::<[u64; 1], String>::insert as *const ());
    black_box(BTreeMap::<[u64; 1], String>::remove::<[u64; 1]> as *const ());
    black_box(BTreeMap::<[u64; 2], String>::insert as *const ());
    black_box(BTreeMap::<[u64; 2], String>::remove::<[u64; 2]> as *const ());
}
