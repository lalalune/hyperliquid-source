//! Block-context transaction views locate a transaction by the enclosing
//! block and its position in that block, as the system-transaction and
//! block-receipt projections already do. The stored record below carries
//! locator fields for a different block (number 99, index 42), mirroring
//! the seeded system transaction in `handlers_and_routing.rs`; a full
//! `eth_getBlockByNumber` / `eth_getBlockByHash` reply and the by-index
//! replies must still report block 1, its hash, and index 0.

use evm::SMALL_BLOCK_GAS_LIMIT;
use evm_rpc::{
    parse_json, EvmRpcServer, ExpensiveCallLimiter, InMemoryEvmRpcBackend, JsonVal, RpcBlock,
    RpcReceipt, RpcTransaction,
};
use global_constants::ChainName;

fn server() -> EvmRpcServer {
    let mut backend = InMemoryEvmRpcBackend::new(ChainName::Mainnet);
    let block_hash = [0xb1; 32];
    let tx_hash = [0xc1; 32];
    backend.insert_tx_and_receipt(
        RpcTransaction {
            hash: tx_hash,
            block_hash: [0xee; 32],
            block_number: 99,
            tx_index: 42,
            from: [0x11; 20],
            to: Some([0x22; 20]),
            value: 42,
            gas: 21_000,
            gas_price: 100_000_000,
            nonce: 6,
            input: vec![],
            dynamic_fee: None,
            blob_count: None,
        },
        RpcReceipt {
            tx_hash,
            block_hash,
            block_number: 1,
            tx_index: 0,
            status: 1,
            gas_used: 21_000,
            blob_gas_price: None,
            cumulative_gas_used: 21_000,
            tx_type: 0,
            logs: vec![],
        },
    );
    backend.insert_block(RpcBlock {
        number: 1,
        hash: block_hash,
        parent_hash: [0u8; 32],
        timestamp: 1_700_000_001,
        is_big_block: false,
        gas_limit: SMALL_BLOCK_GAS_LIMIT,
        gas_used: 21_000,
        base_fee_per_gas: 200_000_000,
        blob_gas_used: None,
        excess_blob_gas: None,
        tx_hashes: vec![tx_hash],
        system_transactions: vec![],
    });
    EvmRpcServer::new(backend, ExpensiveCallLimiter::new(16, 16, 10.0, 10.0))
}

fn assert_locator(tx: &JsonVal) {
    let block_hash = format!("0x{}", "b1".repeat(32));
    assert_eq!(
        tx.get_field("blockHash").unwrap().as_str(),
        Some(block_hash.as_str())
    );
    assert_eq!(tx.get_field("blockNumber").unwrap().as_str(), Some("0x1"));
    assert_eq!(tx.get_field("transactionIndex").unwrap().as_str(), Some("0x0"));
}

#[test]
fn block_views_locate_transactions_by_block_and_position() {
    let mut srv = server();
    let block_hash = format!("0x{}", "b1".repeat(32));
    for request in [
        r#"{"jsonrpc":"2.0","id":1,"method":"eth_getBlockByNumber","params":["0x1",true]}"#.to_owned(),
        format!(
            r#"{{"jsonrpc":"2.0","id":2,"method":"eth_getBlockByHash","params":["{block_hash}",true]}}"#
        ),
    ] {
        let (status, body) = srv.handle_http_body(request.as_bytes());
        assert_eq!(status, 200);
        let reply = parse_json(&body).unwrap();
        let txs = reply
            .get_field("result")
            .unwrap()
            .get_field("transactions")
            .unwrap()
            .as_array()
            .unwrap();
        assert_eq!(txs.len(), 1, "{body}");
        assert_locator(&txs[0]);
    }
    for request in [
        r#"{"jsonrpc":"2.0","id":3,"method":"eth_getTransactionByBlockNumberAndIndex","params":["0x1","0x0"]}"#.to_owned(),
        format!(
            r#"{{"jsonrpc":"2.0","id":4,"method":"eth_getTransactionByBlockHashAndIndex","params":["{block_hash}","0x0"]}}"#
        ),
    ] {
        let (status, body) = srv.handle_http_body(request.as_bytes());
        assert_eq!(status, 200);
        let reply = parse_json(&body).unwrap();
        assert_locator(reply.get_field("result").unwrap());
    }
}
