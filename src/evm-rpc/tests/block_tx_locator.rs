//! Block-scoped transaction replies must take their locator
//! (`blockHash`/`blockNumber`/`transactionIndex`) from the containing
//! block, like `eth_getBlockReceipts` and the system-tx projection do.
//! A stored transaction row whose locator is stale (the block at that
//! height was replaced) must not leak the old hash/height/index into
//! `eth_getBlockByNumber` (full txs) or
//! `eth_getTransactionByBlock{Number,Hash}AndIndex`.

use evm_rpc::{
    parse_json, EvmRpcServer, ExpensiveCallLimiter, InMemoryEvmRpcBackend, JsonVal, RpcBlock,
    RpcTransaction,
};
use global_constants::ChainName;

fn server() -> EvmRpcServer {
    let mut backend = InMemoryEvmRpcBackend::new(ChainName::Mainnet);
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
    for (i, hash) in [[0xc0; 32], [0xc1; 32]].into_iter().enumerate() {
        backend.transactions.insert(
            hash,
            RpcTransaction {
                hash,
                // Stale locator: old block hash/height, index 0 for both.
                block_hash: [0xaa; 32],
                block_number: 0xdead,
                tx_index: 0,
                from: [0x11; 20],
                to: Some([0x22; 20]),
                value: 0,
                gas: 21_000,
                gas_price: 1,
                nonce: i as u64,
                input: vec![],
                dynamic_fee: None,
                blob_count: None,
            },
        );
    }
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

fn check_locator(tx: &JsonVal, index: &str) {
    let field = |key: &str| tx.get_field(key).and_then(JsonVal::as_str).unwrap();
    assert_eq!(field("blockHash"), format!("0x{}", "b7".repeat(32)));
    assert_eq!(field("blockNumber"), "0x7");
    assert_eq!(field("transactionIndex"), index);
}

#[test]
fn block_scoped_tx_locator_comes_from_containing_block() {
    let mut srv = server();
    let block = call(
        &mut srv,
        r#"{"jsonrpc":"2.0","id":1,"method":"eth_getBlockByNumber","params":["0x7",true]}"#,
    );
    let txs = block
        .get_field("transactions")
        .and_then(JsonVal::as_array)
        .unwrap();
    assert_eq!(txs.len(), 2);
    check_locator(&txs[0], "0x0");
    check_locator(&txs[1], "0x1");

    let by_number = call(
        &mut srv,
        r#"{"jsonrpc":"2.0","id":2,"method":"eth_getTransactionByBlockNumberAndIndex","params":["0x7","0x1"]}"#,
    );
    check_locator(&by_number, "0x1");

    let hash = format!("0x{}", "b7".repeat(32));
    let by_hash = call(
        &mut srv,
        &format!(
            r#"{{"jsonrpc":"2.0","id":3,"method":"eth_getTransactionByBlockHashAndIndex","params":["{hash}","0x1"]}}"#
        ),
    );
    check_locator(&by_hash, "0x1");
}
