use evm::SMALL_BLOCK_GAS_LIMIT;
use evm_rpc::{
    EvmRpcServer, ExpensiveCallLimiter, InMemoryEvmRpcBackend, RpcBlock, RpcReceipt,
    RpcTransaction,
};
use global_constants::ChainName;

fn seeded_server() -> EvmRpcServer {
    let mut backend = InMemoryEvmRpcBackend::new(ChainName::Mainnet);
    let block_hash = [0xb1; 32];
    let tx_hash = [0xc1; 32];
    backend.insert_tx_and_receipt(
        RpcTransaction {
            hash: tx_hash,
            block_hash,
            block_number: 1,
            tx_index: 0,
            from: [0x11; 20],
            to: Some([0x22; 20]),
            value: 42,
            gas: 21_000,
            gas_price: 100_000_000,
            nonce: 6,
            input: vec![0x01, 0x02],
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
        gas_used: 1_500_000,
        base_fee_per_gas: 200_000_000,
        blob_gas_used: None,
        excess_blob_gas: None,
        tx_hashes: vec![tx_hash],
        system_transactions: vec![],
    });
    EvmRpcServer::new(backend, ExpensiveCallLimiter::new(2, 2, 5.0, 5.0))
}

#[test]
fn tx_by_block_reads_accept_named_params() {
    let mut srv = seeded_server();
    let block_hash = format!("0x{}", "b1".repeat(32));
    let tx_hash = format!("0x{}", "c1".repeat(32));

    // Named selector + index return the same transaction as positional.
    for req in [
        r#"{"jsonrpc":"2.0","id":1,"method":"eth_getTransactionByBlockNumberAndIndex","params":{"number":"0x1","index":"0x0"}}"#.to_string(),
        format!(
            r#"{{"jsonrpc":"2.0","id":2,"method":"eth_getTransactionByBlockHashAndIndex","params":{{"hash":"{block_hash}","index":"0x0"}}}}"#
        ),
        // Field order does not matter in a params object.
        r#"{"jsonrpc":"2.0","id":3,"method":"eth_getTransactionByBlockNumberAndIndex","params":{"index":"0x0","number":"0x1"}}"#.to_string(),
    ] {
        let (code, body) = srv.handle_http_body(req.as_bytes());
        assert_eq!(code, 200);
        assert!(body.contains(&tx_hash), "req={req} got={body}");
        assert!(body.contains(r#""value":"0x2a""#), "req={req} got={body}");
    }

    // Out-of-range index and pending keep the positional null reply.
    for req in [
        r#"{"jsonrpc":"2.0","id":4,"method":"eth_getTransactionByBlockNumberAndIndex","params":{"number":"0x1","index":"0x1"}}"#,
        r#"{"jsonrpc":"2.0","id":5,"method":"eth_getTransactionByBlockNumberAndIndex","params":{"number":"pending","index":"0x0"}}"#,
    ] {
        let (code, body) = srv.handle_http_body(req.as_bytes());
        assert_eq!(code, 200);
        assert!(body.contains(r#""result":null"#), "req={req} got={body}");
    }

    // A repeated field, a missing field, and a non-hex index are invalid.
    for req in [
        r#"{"jsonrpc":"2.0","id":6,"method":"eth_getTransactionByBlockNumberAndIndex","params":{"number":"0x1","number":"0x1","index":"0x0"}}"#.to_string(),
        r#"{"jsonrpc":"2.0","id":7,"method":"eth_getTransactionByBlockNumberAndIndex","params":{"number":"0x1"}}"#.to_string(),
        format!(
            r#"{{"jsonrpc":"2.0","id":8,"method":"eth_getTransactionByBlockHashAndIndex","params":{{"hash":"{block_hash}","index":"zero"}}}}"#
        ),
    ] {
        let (code, body) = srv.handle_http_body(req.as_bytes());
        assert_eq!(code, 200);
        assert!(
            body.contains(r#""message":"Invalid params""#),
            "req={req} got={body}"
        );
    }
}
