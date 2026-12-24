use evm::{EvmAccountRecord, SMALL_BLOCK_GAS_LIMIT};
use evm_rpc::{EvmRpcServer, ExpensiveCallLimiter, InMemoryEvmRpcBackend, RpcBlock};
use global_constants::ChainName;

fn seeded_server() -> EvmRpcServer {
    let mut backend = InMemoryEvmRpcBackend::new(ChainName::Mainnet);
    backend.state.set_account(
        [0x11; 20],
        EvmAccountRecord {
            nonce: 7,
            balance: 0x1234_5678,
            code_hash: [0u8; 32],
        },
    );
    backend
        .state
        .set_contract([0x22; 20], [0xaa; 32], vec![0x60, 0x2a, 0x60, 0x00, 0xf3]);
    let mut slot = [0u8; 32];
    slot[31] = 0x05;
    let mut slot_val = [0u8; 32];
    slot_val[31] = 0x99;
    backend.state.sstore([0x22; 20], slot, slot_val);
    backend.insert_block(RpcBlock {
        number: 1,
        hash: [0xb1; 32],
        parent_hash: [0u8; 32],
        timestamp: 1_700_000_001,
        is_big_block: false,
        gas_limit: SMALL_BLOCK_GAS_LIMIT,
        gas_used: 21_000,
        base_fee_per_gas: 200_000_000,
        blob_gas_used: None,
        excess_blob_gas: None,
        tx_hashes: vec![],
        system_transactions: vec![],
    });
    EvmRpcServer::new(backend, ExpensiveCallLimiter::new(2, 2, 5.0, 5.0))
}

fn call(srv: &mut EvmRpcServer, method: &str, params: &str) -> String {
    let req = format!(r#"{{"jsonrpc":"2.0","id":1,"method":"{method}","params":{params}}}"#);
    let (status, body) = srv.handle_http_body(req.as_bytes());
    assert_eq!(status, 200);
    body
}

#[test]
fn account_state_reads_accept_eip1898_object_block_id() {
    let mut srv = seeded_server();
    let user = format!("0x{}", "11".repeat(20));
    let contract = format!("0x{}", "22".repeat(20));
    let hash = format!("0x{}", "b1".repeat(32));
    let selectors = [
        format!(r#"{{"blockHash":"{hash}"}}"#),
        format!(r#"{{"blockHash":"{hash}","requireCanonical":true}}"#),
        format!(r#"{{"blockHash":"{hash}","requireCanonical":false}}"#),
        r#"{"blockNumber":"0x1"}"#.to_string(),
        r#"{"blockNumber":"latest"}"#.to_string(),
    ];
    for selector in &selectors {
        let cases = [
            (
                "eth_getBalance",
                format!(r#"["{user}",{selector}]"#),
                r#""result":"0x12345678""#.to_string(),
            ),
            (
                "eth_getTransactionCount",
                format!(r#"["{user}",{selector}]"#),
                r#""result":"0x7""#.to_string(),
            ),
            (
                "eth_getCode",
                format!(r#"["{contract}",{selector}]"#),
                r#""result":"0x602a6000f3""#.to_string(),
            ),
            (
                "eth_getStorageAt",
                format!(r#"["{contract}","0x5",{selector}]"#),
                format!(r#""result":"0x{}99""#, "00".repeat(31)),
            ),
            (
                "eth_call",
                format!(r#"[{{"to":"{contract}"}},{selector}]"#),
                r#""result":"0x""#.to_string(),
            ),
        ];
        for (method, params, expected) in cases {
            let body = call(&mut srv, method, &params);
            assert!(body.contains(&expected), "{method} {params} got {body}");
        }
    }

    // Named forms route through the same resolver.
    let body = call(
        &mut srv,
        "eth_getStorageAt",
        &format!(r#"{{"address":"{contract}","index":"0x5","blockId":{{"blockHash":"{hash}"}}}}"#),
    );
    assert!(body.contains(r#""result":"0x"#), "got {body}");
    let body = call(
        &mut srv,
        "eth_getCode",
        &format!(r#"{{"address":"{contract}","blockId":{{"blockNumber":"0x1"}}}}"#),
    );
    assert!(body.contains(r#""result":"0x602a6000f3""#), "got {body}");

    // The arms are exclusive, requireCanonical is a bool on the hash arm,
    // and any other key is invalid params, as in eth_getBlockReceipts.
    for selector in [
        format!(r#"{{"blockHash":"{hash}","blockNumber":"0x1"}}"#),
        format!(r#"{{"blockHash":"{hash}","requireCanonical":null}}"#),
        r#"{"blockNumber":"0x1","requireCanonical":true}"#.to_string(),
        r#"{"blockNumber":"0x1","extra":0}"#.to_string(),
        r#"{}"#.to_string(),
    ] {
        let body = call(
            &mut srv,
            "eth_getCode",
            &format!(r#"["{contract}",{selector}]"#),
        );
        assert!(body.contains(r#""code":-32602"#), "{selector} got {body}");
    }

    // An unknown hash is refused exactly like the bare-string hash arm.
    let unknown = format!("0x{}", "ff".repeat(32));
    let body = call(
        &mut srv,
        "eth_getCode",
        &format!(r#"["{contract}",{{"blockHash":"{unknown}"}}]"#),
    );
    assert!(body.contains(r#""code":-32602"#), "got {body}");
}
