//! A transaction reached through its containing block must carry that block's
//! locator (`blockHash`/`blockNumber`/`transactionIndex`), as the system-tx
//! and block-receipts replies already rebuild it, not a stale stored locator.

use evm_rpc::{
    EvmRpcServer, ExpensiveCallLimiter, InMemoryEvmRpcBackend, RpcBlock, RpcTransaction,
};
use global_constants::ChainName;

fn tx(hash: [u8; 32]) -> RpcTransaction {
    RpcTransaction {
        hash,
        // Deliberately stale locator, like the seeded system-tx row.
        block_hash: [0xde; 32],
        block_number: 99,
        tx_index: 42,
        from: [0x11; 20],
        to: Some([0x22; 20]),
        value: 1,
        gas: 21_000,
        gas_price: 1,
        nonce: 0,
        input: Vec::new(),
        dynamic_fee: None,
        blob_count: None,
    }
}

#[test]
fn block_reached_transactions_use_containing_block_locator() {
    let block_hash = [0xb1; 32];
    let first = [0xc1; 32];
    let second = [0xc2; 32];
    let mut backend = InMemoryEvmRpcBackend::new(ChainName::Mainnet);
    backend.transactions.insert(first, tx(first));
    backend.transactions.insert(second, tx(second));
    backend.insert_block(RpcBlock {
        number: 1,
        hash: block_hash,
        parent_hash: [0; 32],
        timestamp: 1_700_000_001,
        is_big_block: false,
        gas_limit: 30_000_000,
        gas_used: 42_000,
        base_fee_per_gas: 1,
        blob_gas_used: None,
        excess_blob_gas: None,
        tx_hashes: vec![first, second],
        system_transactions: Vec::new(),
    });
    let mut srv = EvmRpcServer::new(backend, ExpensiveCallLimiter::new(2, 2, 5.0, 5.0));
    let block_hex = format!("0x{}", "b1".repeat(32));
    let requests = [
        r#"{"jsonrpc":"2.0","id":1,"method":"eth_getBlockByNumber","params":["0x1",true]}"#
            .to_string(),
        format!(
            r#"{{"jsonrpc":"2.0","id":2,"method":"eth_getBlockByHash","params":["{block_hex}",true]}}"#
        ),
        r#"{"jsonrpc":"2.0","id":3,"method":"eth_getTransactionByBlockNumberAndIndex","params":["0x1","0x1"]}"#
            .to_string(),
        format!(
            r#"{{"jsonrpc":"2.0","id":4,"method":"eth_getTransactionByBlockHashAndIndex","params":["{block_hex}","0x1"]}}"#
        ),
    ];
    for (i, req) in requests.iter().enumerate() {
        let (code, body) = srv.handle_http_body(req.as_bytes());
        assert_eq!(code, 200);
        assert!(
            body.contains(&format!(r#""blockHash":"{block_hex}""#)),
            "req {i}: {body}"
        );
        assert!(body.contains(r#""blockNumber":"0x1""#), "req {i}: {body}");
        assert!(!body.contains(&"de".repeat(32)), "req {i}: {body}");
        assert!(!body.contains(r#""blockNumber":"0x63""#), "req {i}: {body}");
        assert!(
            !body.contains(r#""transactionIndex":"0x2a""#),
            "req {i}: {body}"
        );
    }
    // Full-block form keeps each transaction's position in the block.
    let (_, body) = srv.handle_http_body(requests[0].as_bytes());
    assert!(body.contains(r#""transactionIndex":"0x0""#), "{body}");
    assert!(body.contains(r#""transactionIndex":"0x1""#), "{body}");
    // By-index form reports the requested index.
    let (_, body) = srv.handle_http_body(requests[2].as_bytes());
    assert!(body.contains(r#""transactionIndex":"0x1""#), "{body}");
}
