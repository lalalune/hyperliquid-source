use evm::SMALL_BLOCK_GAS_LIMIT;
use evm_rpc::{
    parse_json, EvmRpcServer, ExpensiveCallLimiter, InMemoryEvmRpcBackend, JsonVal, RpcBlock,
    RpcReceipt, RpcTransaction,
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
            nonce: 0,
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

fn call(server: &mut EvmRpcServer, request: &str) -> JsonVal {
    let (status, body) = server.handle_http_body(request.as_bytes());
    assert_eq!(status, 200, "{body}");
    parse_json(&body).unwrap_or_else(|()| panic!("invalid JSON: {body}"))
}

#[test]
fn get_block_by_number_and_hash_accept_named_params() {
    let mut server = seeded_server();
    let block_hash = format!("0x{}", "b1".repeat(32));
    let tx_hash = format!("0x{}", "c1".repeat(32));

    // Named selector + full-transactions flag: full transaction objects.
    for request in [
        r#"{"jsonrpc":"2.0","id":1,"method":"eth_getBlockByNumber","params":{"number":"0x1","full":true}}"#.to_string(),
        format!(
            r#"{{"jsonrpc":"2.0","id":2,"method":"eth_getBlockByHash","params":{{"hash":"{block_hash}","full":true}}}}"#
        ),
    ] {
        let reply = call(&mut server, &request);
        let result = reply.get_field("result").expect("result");
        assert_eq!(result.get_field("number").and_then(JsonVal::as_str), Some("0x1"));
        assert_eq!(
            result.get_field("hash").and_then(JsonVal::as_str),
            Some(block_hash.as_str())
        );
        let txs = result
            .get_field("transactions")
            .and_then(JsonVal::as_array)
            .expect("transactions array");
        assert_eq!(txs.len(), 1);
        assert_eq!(
            txs[0].get_field("hash").and_then(JsonVal::as_str),
            Some(tx_hash.as_str())
        );
        assert_eq!(txs[0].get_field("gas").and_then(JsonVal::as_str), Some("0x5208"));
    }

    // Without the full objects the reply has the hashes.
    let reply = call(
        &mut server,
        r#"{"jsonrpc":"2.0","id":3,"method":"eth_getBlockByNumber","params":{"number":"0x1","full":false,"other":1}}"#,
    );
    let txs = reply
        .get_field("result")
        .and_then(|result| result.get_field("transactions"))
        .and_then(JsonVal::as_array)
        .expect("transactions array");
    assert_eq!(txs.len(), 1);
    assert_eq!(txs[0].as_str(), Some(tx_hash.as_str()));

    // #115 requires both fields (`0x1f8bba0`, `0x1f4cb80`), refuses a repeated one,
    // and knows no other names for them.
    for request in [
        r#"{"jsonrpc":"2.0","id":4,"method":"eth_getBlockByNumber","params":{"number":"0x1","number":"0x1","full":true}}"#,
        r#"{"jsonrpc":"2.0","id":5,"method":"eth_getBlockByHash","params":{"full":true}}"#,
        r#"{"jsonrpc":"2.0","id":7,"method":"eth_getBlockByNumber","params":{"number":"0x1"}}"#,
        r#"{"jsonrpc":"2.0","id":8,"method":"eth_getBlockByNumber","params":{"blockNumber":"0x1","full":true}}"#,
        r#"{"jsonrpc":"2.0","id":6,"method":"eth_getBlockByNumber","params":{"number":"0x1","full":"true"}}"#,
    ] {
        let reply = call(&mut server, request);
        let error = reply.get_field("error").expect("error");
        assert_eq!(
            error.get_field("message").and_then(JsonVal::as_str),
            Some("Invalid params"),
            "{request}"
        );
    }
}
