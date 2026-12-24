//! A transaction selected through its containing block must report that
//! block's locator: `eth_getTransactionByBlockNumberAndIndex`,
//! `eth_getTransactionByBlockHashAndIndex` and the full-transaction block
//! replies derive `blockHash`/`blockNumber`/`transactionIndex` from the
//! block and position the caller selected, like the system-transaction
//! reply and the `eth_getBlockReceipts` mapper already do, instead of
//! echoing a stale locator stored on the transaction row.

use evm_rpc::{
    parse_json, EvmRpcServer, ExpensiveCallLimiter, InMemoryEvmRpcBackend, JsonVal, RpcBlock,
    RpcReceipt, RpcTransaction,
};
use global_constants::ChainName;

fn server_with_stale_tx_row() -> EvmRpcServer {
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
    // The second transaction's stored row still carries the locator of a
    // replaced block: stale hash 0xaa.., stale height 9, stale index 0.
    backend.insert_tx_and_receipt(
        RpcTransaction {
            hash: [0xc1; 32],
            block_hash: [0xaa; 32],
            block_number: 9,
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
            block_number: 9,
            tx_index: 0,
            status: 1,
            gas_used: 21_000,
            blob_gas_price: None,
            cumulative_gas_used: 42_000,
            tx_type: 0,
            logs: vec![],
        },
    );
    EvmRpcServer::new(backend, ExpensiveCallLimiter::new(16, 16, 10.0, 10.0))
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

fn assert_locator(tx: &JsonVal) {
    let block_hash = format!("0x{}", "b7".repeat(32));
    assert_eq!(
        tx.get_field("blockHash").and_then(JsonVal::as_str),
        Some(block_hash.as_str())
    );
    assert_eq!(
        tx.get_field("blockNumber").and_then(JsonVal::as_str),
        Some("0x7")
    );
    assert_eq!(
        tx.get_field("transactionIndex").and_then(JsonVal::as_str),
        Some("0x1")
    );
}

#[test]
fn by_block_number_and_index_locator_comes_from_containing_block() {
    let mut srv = server_with_stale_tx_row();
    let tx = call(
        &mut srv,
        r#"{"jsonrpc":"2.0","id":1,"method":"eth_getTransactionByBlockNumberAndIndex","params":["0x7","0x1"]}"#,
    );
    assert_locator(&tx);
}

#[test]
fn by_block_hash_and_index_locator_comes_from_containing_block() {
    let mut srv = server_with_stale_tx_row();
    let tx = call(
        &mut srv,
        &format!(
            r#"{{"jsonrpc":"2.0","id":1,"method":"eth_getTransactionByBlockHashAndIndex","params":["0x{}","0x1"]}}"#,
            "b7".repeat(32)
        ),
    );
    assert_locator(&tx);
}

#[test]
fn full_block_transactions_locator_comes_from_containing_block() {
    let mut srv = server_with_stale_tx_row();
    let block = call(
        &mut srv,
        r#"{"jsonrpc":"2.0","id":1,"method":"eth_getBlockByNumber","params":["0x7",true]}"#,
    );
    let txs = block
        .get_field("transactions")
        .and_then(JsonVal::as_array)
        .unwrap();
    // Only the second transaction has a stored row; it keeps position 1.
    assert_eq!(txs.len(), 1);
    assert_locator(&txs[0]);
}
