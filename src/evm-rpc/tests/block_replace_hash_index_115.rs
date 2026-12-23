//! Replacing the block stored at a height must retire the replaced block's
//! hash from the hash index, so by-hash lookups never return a block whose
//! hash differs from the queried hash.

use evm_rpc::{InMemoryEvmRpcBackend, RpcBlock};
use global_constants::ChainName;

fn block(number: u64, hash: [u8; 32]) -> RpcBlock {
    RpcBlock {
        number,
        hash,
        parent_hash: [0; 32],
        timestamp: 0x6000_0000,
        is_big_block: false,
        gas_limit: 30_000_000,
        gas_used: 21_000,
        base_fee_per_gas: 7,
        blob_gas_used: None,
        excess_blob_gas: None,
        tx_hashes: Vec::new(),
        system_transactions: Vec::new(),
    }
}

#[test]
fn replacing_block_at_height_retires_old_hash() {
    let mut backend = InMemoryEvmRpcBackend::new(ChainName::Mainnet);
    backend.insert_block(block(5, [0xaa; 32]));
    backend.insert_block(block(5, [0xbb; 32]));
    assert!(backend.block_by_hash_115(&[0xaa; 32]).unwrap().is_none());
    let current = backend.block_by_hash_115(&[0xbb; 32]).unwrap().unwrap();
    assert_eq!(current.hash, [0xbb; 32]);
    assert_eq!(current.number, 5);
}

#[test]
fn reinserting_same_block_keeps_hash() {
    let mut backend = InMemoryEvmRpcBackend::new(ChainName::Mainnet);
    backend.insert_block(block(5, [0xaa; 32]));
    backend.insert_block(block(5, [0xaa; 32]));
    assert_eq!(
        backend.block_by_hash_115(&[0xaa; 32]).unwrap().unwrap().number,
        5
    );
}
