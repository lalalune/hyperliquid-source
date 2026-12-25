use evm::SMALL_BLOCK_GAS_LIMIT;
use evm_rpc::{
    parse_json, EvmRpcServer, ExpensiveCallLimiter, InMemoryEvmRpcBackend, JsonVal, RpcBlock,
};
use global_constants::ChainName;

fn server_with_block() -> EvmRpcServer {
    let mut backend = InMemoryEvmRpcBackend::new(ChainName::Mainnet);
    backend.insert_block(RpcBlock {
        number: 1,
        hash: [0xb1; 32],
        parent_hash: [0xa0; 32],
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
    EvmRpcServer::new(backend, ExpensiveCallLimiter::new(16, 16, 10.0, 10.0))
}

#[test]
fn block_object_carries_the_constant_header_fields() {
    let mut server = server_with_block();
    let hash = format!("0x{}", "b1".repeat(32));
    // The constant fields of `block_view::BlockHeader::block_json`, the
    // serializer behind the hl-node block replies: zero beneficiary/state
    // root/mix hash/parent beacon root (32-byte data, full width), an
    // 8-byte zero nonce, empty extraData, zero difficulty (minimal
    // quantity) and the empty-trie withdrawals root.
    let expected: [(&str, &str); 9] = [
        ("miner", "0x0000000000000000000000000000000000000000"),
        (
            "stateRoot",
            "0x0000000000000000000000000000000000000000000000000000000000000000",
        ),
        ("difficulty", "0x0"),
        ("extraData", "0x"),
        (
            "mixHash",
            "0x0000000000000000000000000000000000000000000000000000000000000000",
        ),
        ("nonce", "0x0000000000000000"),
        (
            "withdrawalsRoot",
            "0x56e81f171bcc55a6ff8345e692c0f86e5b48e01b996cadc001622fb5e363b421",
        ),
        (
            "parentBeaconBlockRoot",
            "0x0000000000000000000000000000000000000000000000000000000000000000",
        ),
        ("baseFeePerGas", "0xbebc200"),
    ];
    for (method, selector) in [
        ("eth_getBlockByNumber", "0x1"),
        ("eth_getBlockByHash", hash.as_str()),
    ] {
        for full in [false, true] {
            let request = format!(
                r#"{{"jsonrpc":"2.0","id":1,"method":"{method}","params":["{selector}",{full}]}}"#
            );
            let (status, body) = server.handle_http_body(request.as_bytes());
            assert_eq!(status, 200);
            let reply = parse_json(&body)
                .unwrap_or_else(|()| panic!("invalid JSON from {method}: {body}"));
            let result = reply.get_field("result").unwrap();
            for (field, value) in expected {
                assert_eq!(
                    result.get_field(field),
                    Some(&JsonVal::Str(value.to_owned())),
                    "{method} full={full} field {field}: {body}"
                );
                assert_eq!(body.matches(&format!(r#""{field}":"#)).count(), 1);
            }
            assert!(
                result
                    .get_field("withdrawals")
                    .unwrap()
                    .as_array()
                    .unwrap()
                    .is_empty(),
                "{method} full={full}: {body}"
            );
        }
    }
}
