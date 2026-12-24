//! `eth_feeHistory` reward rows pair each transaction with its own receipt by hash.
//! A hash missing either record is skipped in place (as in `eth_getBlockReceipts`);
//! it must not shift the cumulative-gas pairing of the transactions after it.
use evm_rpc::{
    EvmRpcServer, ExpensiveCallLimiter, InMemoryEvmRpcBackend, RpcBlock, RpcReceipt,
    RpcTransaction,
};
use global_constants::ChainName;

fn block(tx_hashes: Vec<[u8; 32]>) -> RpcBlock {
    RpcBlock {
        number: 1,
        hash: [0x01; 32],
        parent_hash: [0x00; 32],
        timestamp: 1_700_000_001,
        is_big_block: false,
        gas_limit: 200_000,
        gas_used: 142_000,
        base_fee_per_gas: 0,
        blob_gas_used: None,
        excess_blob_gas: None,
        tx_hashes,
        system_transactions: Vec::new(),
    }
}

fn transaction(hash: [u8; 32], index: u64, gas_price: u64) -> RpcTransaction {
    RpcTransaction {
        hash,
        block_hash: [0x01; 32],
        block_number: 1,
        tx_index: index,
        from: [0x11; 20],
        to: Some([0x22; 20]),
        value: 0,
        gas: 21_000,
        gas_price: gas_price.into(),
        nonce: index,
        input: Vec::new(),
        dynamic_fee: None,
        blob_count: None,
    }
}

fn receipt(hash: [u8; 32], index: u64, cumulative_gas_used: u64) -> RpcReceipt {
    RpcReceipt {
        tx_hash: hash,
        block_hash: [0x01; 32],
        block_number: 1,
        tx_index: index,
        status: 1,
        gas_used: 0,
        blob_gas_price: None,
        cumulative_gas_used,
        tx_type: 0,
        logs: Vec::new(),
    }
}

fn median_reward(backend: InMemoryEvmRpcBackend) -> String {
    let mut server = EvmRpcServer::new(backend, ExpensiveCallLimiter::new(2, 2, 5.0, 5.0));
    server
        .handle_http_body(
            br#"{"jsonrpc":"2.0","id":7,"method":"eth_feeHistory","params":["0x1","latest",[50]]}"#,
        )
        .1
}

#[test]
fn transaction_without_receipt_does_not_steal_the_next_cumulative_gas() {
    // A (tip 100) has no receipt; B (tip 1) and C (tip 2) end at cumulative
    // 121_000 / 142_000. Pairing by hash leaves B and C as the reward rows, so
    // the median is B's 1. Collecting transactions and receipts independently
    // zipped A with B's cumulative gas and dropped C, reporting 100 instead.
    let hashes = [[0xa1; 32], [0xa2; 32], [0xa3; 32]];
    let mut backend = InMemoryEvmRpcBackend::new(ChainName::Mainnet);
    backend.insert_block(block(hashes.to_vec()));
    backend
        .transactions
        .insert(hashes[0], transaction(hashes[0], 0, 100));
    backend.insert_tx_and_receipt(transaction(hashes[1], 1, 1), receipt(hashes[1], 1, 121_000));
    backend.insert_tx_and_receipt(transaction(hashes[2], 2, 2), receipt(hashes[2], 2, 142_000));

    let response = median_reward(backend);
    assert!(response.contains(r#""reward":[["0x1"]]"#), "{response}");
}

#[test]
fn receipt_without_transaction_does_not_shift_later_pairings() {
    // A's receipt (cumulative 100_000) has no transaction record; B (tip 1) and
    // C (tip 100) each used 21_000 gas. Pairing by hash weights B and C by
    // their own 21_000, so the median threshold (71_000 of 142_000) passes B
    // and selects C's 100. Independent collection weighted B by A's whole
    // 100_000 cumulative gas and reported 1 instead.
    let hashes = [[0xb1; 32], [0xb2; 32], [0xb3; 32]];
    let mut backend = InMemoryEvmRpcBackend::new(ChainName::Mainnet);
    backend.insert_block(block(hashes.to_vec()));
    backend.receipts.insert(hashes[0], receipt(hashes[0], 0, 100_000));
    backend.insert_tx_and_receipt(transaction(hashes[1], 1, 1), receipt(hashes[1], 1, 121_000));
    backend.insert_tx_and_receipt(
        transaction(hashes[2], 2, 100),
        receipt(hashes[2], 2, 142_000),
    );

    let response = median_reward(backend);
    assert!(response.contains(r#""reward":[["0x64"]]"#), "{response}");
}
