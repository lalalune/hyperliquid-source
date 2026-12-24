//! `eth_feeHistory` reward rows pair each transaction with its own receipt.
//!
//! The reward window needs, per transaction in block order, the fee cap and
//! the receipt's cumulative gas. Building those as two independently
//! filtered lists and zipping them shifts every pairing after a transaction
//! without a receipt (or a receipt without a transaction): the cumulative
//! gas of a later transaction is then weighted at an earlier transaction's
//! tip. `eth_getBlockReceipts` already skips a transaction without a stored
//! receipt while keeping the others at their block position; the reward
//! window must pair by hash the same way.
use evm_rpc::{
    EvmRpcServer, ExpensiveCallLimiter, InMemoryEvmRpcBackend, RpcBlock, RpcReceipt, RpcTransaction,
};
use global_constants::ChainName;

fn block(tx_hashes: Vec<[u8; 32]>) -> RpcBlock {
    RpcBlock {
        number: 1,
        hash: [1; 32],
        parent_hash: [0; 32],
        timestamp: 1_700_000_001,
        is_big_block: false,
        gas_limit: 200,
        gas_used: 100,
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
        block_hash: [1; 32],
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
        block_hash: [1; 32],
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

fn reward(backend: InMemoryEvmRpcBackend) -> String {
    let mut server = EvmRpcServer::new(backend, ExpensiveCallLimiter::new(2, 2, 5.0, 5.0));
    let request =
        r#"{"jsonrpc":"2.0","id":7,"method":"eth_feeHistory","params":["0x1","latest",[50,85]]}"#;
    server.handle_http_body(request.as_bytes()).1
}

/// Block of three: tips 100 (cumulative 10), 1 (no receipt), 2 (cumulative
/// 100). Paired by hash the rows are (100, 10 gas) and (2, 90 gas), so both
/// percentiles land on tip 2. Zipping independently filtered lists pairs
/// tip 1 with the 90-gas span instead and reports 0x1.
#[test]
fn tx_without_receipt_does_not_shift_reward_pairing() {
    let hashes = [[0xa1; 32], [0xa2; 32], [0xa3; 32]];
    let mut backend = InMemoryEvmRpcBackend::new(ChainName::Mainnet);
    backend.insert_block(block(hashes.to_vec()));
    backend.insert_tx_and_receipt(transaction(hashes[0], 0, 100), receipt(hashes[0], 0, 10));
    backend
        .transactions
        .insert(hashes[1], transaction(hashes[1], 1, 1));
    backend.insert_tx_and_receipt(transaction(hashes[2], 2, 2), receipt(hashes[2], 2, 100));

    let response = reward(backend);
    assert!(
        response.contains(r#""reward":[["0x2","0x2"]]"#),
        "{response}"
    );
}

/// Mirror case: tips 100 (cumulative 10) and 2 (cumulative 100) with an
/// orphan receipt (cumulative 90) between them. Paired by hash the rows are
/// (100, 10 gas) and (2, 90 gas); zipping filtered lists weights tip 2 with
/// only 80 gas, so the 85th percentile jumps to tip 100.
#[test]
fn receipt_without_tx_does_not_shift_reward_pairing() {
    let hashes = [[0xb1; 32], [0xb2; 32], [0xb3; 32]];
    let mut backend = InMemoryEvmRpcBackend::new(ChainName::Mainnet);
    backend.insert_block(block(hashes.to_vec()));
    backend.insert_tx_and_receipt(transaction(hashes[0], 0, 100), receipt(hashes[0], 0, 10));
    backend
        .receipts
        .insert(hashes[1], receipt(hashes[1], 1, 90));
    backend.insert_tx_and_receipt(transaction(hashes[2], 2, 2), receipt(hashes[2], 2, 100));

    let response = reward(backend);
    assert!(
        response.contains(r#""reward":[["0x2","0x2"]]"#),
        "{response}"
    );
}
