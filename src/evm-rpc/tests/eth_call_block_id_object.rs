use evm::SMALL_BLOCK_GAS_LIMIT;
use evm_rpc::{EvmRpcServer, ExpensiveCallLimiter, InMemoryEvmRpcBackend, RpcBlock};
use global_constants::ChainName;

fn server() -> EvmRpcServer {
    let mut backend = InMemoryEvmRpcBackend::new(ChainName::Mainnet);
    backend.insert_block(RpcBlock {
        number: 1,
        hash: [0xb1; 32],
        parent_hash: [0u8; 32],
        timestamp: 1_700_000_001,
        is_big_block: false,
        gas_limit: SMALL_BLOCK_GAS_LIMIT,
        gas_used: 0,
        base_fee_per_gas: 200_000_000,
        blob_gas_used: None,
        excess_blob_gas: None,
        tx_hashes: vec![],
        system_transactions: vec![],
    });
    EvmRpcServer::new(backend, ExpensiveCallLimiter::new(2, 2, 5.0, 5.0))
}

#[test]
fn eth_call_accepts_eip1898_block_hash_object() {
    let mut srv = server();
    let hash = format!("0x{}", "b1".repeat(32));
    for params in [
        format!(r#"[{{"to":"0x{}"}},{{"blockHash":"{hash}"}}]"#, "22".repeat(20)),
        format!(
            r#"[{{"to":"0x{}"}},{{"blockHash":"{hash}","requireCanonical":true}}]"#,
            "22".repeat(20)
        ),
    ] {
        let req = format!(r#"{{"jsonrpc":"2.0","id":1,"method":"eth_call","params":{params}}}"#);
        let (status, body) = srv.handle_http_body(req.as_bytes());
        assert_eq!(status, 200);
        assert!(body.contains(r#""result":"0x""#), "got {body}");
    }

    // Unknown hash in object form is an error, not a silent latest-state call.
    let unknown = format!("0x{}", "ff".repeat(32));
    let req = format!(
        r#"{{"jsonrpc":"2.0","id":2,"method":"eth_call","params":[{{"to":"0x{}"}},{{"blockHash":"{unknown}"}}]}}"#,
        "22".repeat(20)
    );
    let (_, body) = srv.handle_http_body(req.as_bytes());
    assert!(body.contains(r#""error""#), "got {body}");
    assert!(body.contains("unknown block hash"), "got {body}");
}

#[test]
fn eth_call_eip1898_block_number_object_and_null_require_canonical() {
    let mut srv = server();
    // {"blockNumber":"0x1"} object arm resolves like the string arm.
    let req = format!(
        r#"{{"jsonrpc":"2.0","id":3,"method":"eth_call","params":[{{"to":"0x{}"}},{{"blockNumber":"0x1"}}]}}"#,
        "22".repeat(20)
    );
    let (status, body) = srv.handle_http_body(req.as_bytes());
    assert_eq!(status, 200);
    assert!(body.contains(r#""result":"0x""#), "got {body}");

    // requireCanonical: null is not a boolean -> -32602, not silently false.
    let hash = format!("0x{}", "b1".repeat(32));
    let req = format!(
        r#"{{"jsonrpc":"2.0","id":4,"method":"eth_call","params":[{{"to":"0x{}"}},{{"blockHash":"{hash}","requireCanonical":null}}]}}"#,
        "22".repeat(20)
    );
    let (_, body) = srv.handle_http_body(req.as_bytes());
    assert!(body.contains("-32602"), "got {body}");
}
