//! A receipt row with a stale stored locator must not make
//! `eth_getTransactionReceipt` report log `blockHash`/`transactionIndex`
//! values that disagree with `eth_getBlockReceipts` and `eth_getLogs` for
//! the same log: those siblings derive the locator from the containing
//! block, so the single-receipt reply must too.

use evm_rpc::{
    parse_json, EvmRpcServer, ExpensiveCallLimiter, InMemoryEvmRpcBackend, JsonVal, RpcBlock,
    RpcLog, RpcReceipt, RpcTransaction,
};
use global_constants::ChainName;

fn log(data: u8) -> RpcLog {
    RpcLog {
        block_number: 0xdead,
        block_hash: [0xee; 32],
        tx_hash: None,
        tx_index: 0xdead,
        log_index: 0xdead,
        address: [0x22; 20],
        topics: vec![[0xe0; 32]],
        data: vec![data],
        block_timestamp: None,
        removed: true,
    }
}

fn call(srv: &mut EvmRpcServer, body: &str) -> JsonVal {
    let (status, reply) = srv.handle_http_body(body.as_bytes());
    assert_eq!(status, 200, "{reply}");
    parse_json(&reply)
        .unwrap()
        .get_field("result")
        .unwrap_or_else(|| panic!("result in {reply}"))
        .clone()
}

#[test]
fn single_receipt_log_locator_comes_from_containing_block() {
    let mut backend = InMemoryEvmRpcBackend::new(ChainName::Mainnet);
    // Block 7 as stored now: hash 0xb7.., transactions [0xc0.., 0xc1..].
    backend.insert_block(RpcBlock {
        number: 7,
        hash: [0xb7; 32],
        parent_hash: [0; 32],
        timestamp: 1_700_000_007,
        is_big_block: false,
        gas_limit: 0,
        gas_used: 0,
        base_fee_per_gas: 0,
        blob_gas_used: None,
        excess_blob_gas: None,
        tx_hashes: vec![[0xc0; 32], [0xc1; 32]],
        system_transactions: vec![],
    });
    // The second transaction's receipt row still carries the locator of a
    // replaced block at the same height: stale hash 0xaa.. and index 0.
    backend.insert_tx_and_receipt(
        RpcTransaction {
            hash: [0xc1; 32],
            block_hash: [0xaa; 32],
            block_number: 7,
            tx_index: 0,
            from: [0x11; 20],
            to: Some([0x22; 20]),
            value: 0,
            gas: 21_000,
            gas_price: 1,
            nonce: 1,
            input: vec![],
            dynamic_fee: None,
            blob_count: None,
        },
        RpcReceipt {
            tx_hash: [0xc1; 32],
            block_hash: [0xaa; 32],
            block_number: 7,
            tx_index: 0,
            status: 1,
            gas_used: 21_000,
            blob_gas_price: None,
            cumulative_gas_used: 42_000,
            tx_type: 0,
            logs: vec![log(0xa1)],
        },
    );

    let mut srv = EvmRpcServer::new(backend, ExpensiveCallLimiter::new(16, 16, 10.0, 10.0));
    let block_hash = format!("0x{}", "b7".repeat(32));

    let receipt = call(
        &mut srv,
        &format!(
            r#"{{"jsonrpc":"2.0","id":1,"method":"eth_getTransactionReceipt","params":["0x{}"]}}"#,
            "c1".repeat(32)
        ),
    );
    assert_eq!(
        receipt.get_field("blockHash").and_then(JsonVal::as_str),
        Some(block_hash.as_str())
    );
    assert_eq!(
        receipt.get_field("transactionIndex").and_then(JsonVal::as_str),
        Some("0x1")
    );
    let logs = receipt.get_field("logs").and_then(JsonVal::as_array).unwrap();
    assert_eq!(logs.len(), 1);
    assert_eq!(
        logs[0].get_field("blockHash").and_then(JsonVal::as_str),
        Some(block_hash.as_str())
    );
    assert_eq!(
        logs[0].get_field("transactionIndex").and_then(JsonVal::as_str),
        Some("0x1")
    );
    assert_eq!(
        logs[0].get_field("blockNumber").and_then(JsonVal::as_str),
        Some("0x7")
    );
}

#[test]
fn receipt_absent_from_containing_block_is_not_attributed_to_it() {
    let mut backend = InMemoryEvmRpcBackend::new(ChainName::Mainnet);
    // Block 7 as stored now: hash 0xb7.., transactions [0xc0.., 0xc1..].
    backend.insert_block(RpcBlock {
        number: 7,
        hash: [0xb7; 32],
        parent_hash: [0; 32],
        timestamp: 1_700_000_007,
        is_big_block: false,
        gas_limit: 0,
        gas_used: 0,
        base_fee_per_gas: 0,
        blob_gas_used: None,
        excess_blob_gas: None,
        tx_hashes: vec![[0xc0; 32], [0xc1; 32]],
        system_transactions: vec![],
    });
    // A receipt row from the replaced block at height 7: its transaction
    // 0xc9.. is not in the stored block at all, stored index 1 (where the
    // stored block holds 0xc1.. instead).
    backend.insert_tx_and_receipt(
        RpcTransaction {
            hash: [0xc9; 32],
            block_hash: [0xaa; 32],
            block_number: 7,
            tx_index: 1,
            from: [0x11; 20],
            to: Some([0x22; 20]),
            value: 0,
            gas: 21_000,
            gas_price: 1,
            nonce: 1,
            input: vec![],
            dynamic_fee: None,
            blob_count: None,
        },
        RpcReceipt {
            tx_hash: [0xc9; 32],
            block_hash: [0xaa; 32],
            block_number: 7,
            tx_index: 1,
            status: 1,
            gas_used: 21_000,
            blob_gas_price: None,
            cumulative_gas_used: 42_000,
            tx_type: 0,
            logs: vec![log(0xa1)],
        },
    );

    let mut srv = EvmRpcServer::new(backend, ExpensiveCallLimiter::new(16, 16, 10.0, 10.0));
    let receipt = call(
        &mut srv,
        &format!(
            r#"{{"jsonrpc":"2.0","id":1,"method":"eth_getTransactionReceipt","params":["0x{}"]}}"#,
            "c9".repeat(32)
        ),
    );
    // Not a hybrid of the replacement block's hash and the stale index:
    // the receipt is absent, as the sibling replies would not surface it.
    assert!(matches!(receipt, JsonVal::Null), "{receipt:?}");
}
