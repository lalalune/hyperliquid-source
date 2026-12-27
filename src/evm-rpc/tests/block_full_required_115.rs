//! RE-011 #3922. The standalone server receives the #115 requests recorded by
//! RE-012 #11361. Accepted rows record the selector and flag at handler entry.
use evm_rpc::{
    parse_json, EvmRpcServer, ExpensiveCallLimiter, InMemoryEvmRpcBackend, JsonVal, RpcBlock,
    RpcTransaction,
};
use global_constants::ChainName;

const VECTORS: &str =
    include_str!("../../../research/work-items/RE-012-i11361-evm-read-params/vectors.json");
const HASH: &str = "0x0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20";

fn server() -> EvmRpcServer {
    let mut backend = InMemoryEvmRpcBackend::new(ChainName::Mainnet);
    let hash = std::array::from_fn(|i| (i + 1) as u8);
    let tx = [0xab; 32];
    backend.insert_block(RpcBlock {
        number: 0x1234,
        hash,
        parent_hash: [0; 32],
        timestamp: 1,
        is_big_block: false,
        gas_limit: 30_000_000,
        gas_used: 21_000,
        base_fee_per_gas: 7,
        blob_gas_used: None,
        excess_blob_gas: None,
        tx_hashes: vec![tx],
        system_transactions: vec![],
    });
    backend.transactions.insert(
        tx,
        RpcTransaction {
            hash: tx,
            block_hash: hash,
            block_number: 0x1234,
            tx_index: 0,
            from: [1; 20],
            to: Some([2; 20]),
            value: 0,
            gas: 21_000,
            gas_price: 9,
            nonce: 0,
            input: vec![],
            dynamic_fee: None,
            blob_count: None,
        },
    );
    EvmRpcServer::new(backend, ExpensiveCallLimiter::new(4, 4, 5.0, 5.0))
}

#[test]
fn positional_block_requests_replay_recorded_flags_and_whole_refusals() {
    let mut rpc = server();
    let vectors = parse_json(VECTORS).unwrap();
    for (method, selector) in [
        ("eth_getBlockByNumber", "0x1234"),
        ("eth_getBlockByHash", HASH),
    ] {
        let mut counts = [0; 3];
        let selected = format!(r#""{selector}""#);
        for row in vectors.as_array().unwrap() {
            let row = row.as_array().unwrap();
            if row[0].as_str() != Some(method) {
                continue;
            }
            let params = match row[1].as_str() {
                None => String::new(),
                Some(raw)
                    if matches!(raw, "null" | "[]" | "[ ]")
                        || raw
                            .strip_prefix('[')
                            .is_some_and(|s| s.trim_start().starts_with(&selected)) =>
                {
                    format!(r#","params":{raw}"#)
                }
                _ => continue,
            };
            let req = format!(r#"{{"jsonrpc":"2.0","id":1,"method":"{method}"{params}}}"#);
            let (status, body) = rpc.handle_http_body(req.as_bytes());
            assert_eq!(status, 200, "{req}");
            let expected = row[2].as_str().unwrap();
            if expected.starts_with('{') {
                assert_eq!(body, expected, "{req}");
                counts[0] += 1;
                continue;
            }
            // The interpreter stopped at the method poll. Check which transaction
            // projection the recorded bit selects on the synthetic block above.
            let got = parse_json(&body).unwrap();
            let block = got.get_field("result").unwrap();
            assert_eq!(block.get_field("hash").unwrap().as_str(), Some(HASH));
            let txs = block.get_field("transactions").unwrap().as_array().unwrap();
            assert_eq!(txs.len(), 1);
            let observed = match expected.rsplit_once(", full ").unwrap().1 {
                "0" => {
                    counts[1] += 1;
                    txs[0].as_str()
                }
                "1" => {
                    counts[2] += 1;
                    txs[0].get_field("hash").and_then(JsonVal::as_str)
                }
                other => panic!("unexpected flag {other}"),
            };
            assert_eq!(observed.unwrap(), format!("0x{}", "ab".repeat(32)), "{req}");
        }
        assert_eq!(counts, [10, 1, 4], "{method}");
    }
}

#[test]
fn invalid_selector_precedes_missing_or_malformed_full() {
    let mut rpc = server();
    for method in ["eth_getBlockByNumber", "eth_getBlockByHash"] {
        for params in [r#"["zz"]"#, r#"["zz",null]"#] {
            let request =
                format!(r#"{{"jsonrpc":"2.0","id":4,"method":"{method}","params":{params}}}"#);
            let reply = rpc.handle_http_body(request.as_bytes()).1;
            assert!(reply.contains(r#""code":-32602"#), "{reply}");
            assert!(
                !reply.contains("No more params") && !reply.contains("expected a boolean"),
                "{reply}"
            );
        }
    }
}

#[test]
fn second_argument_positions_use_the_raw_bytes_after_each_comma() {
    let request = br#"[
        {"jsonrpc":"2.0","id":1,"method":"eth_getBlockByNumber","params":["0x1234" ,
  null]},
        {"jsonrpc":"2.0","id":2,"method":"eth_getBlockByNumber","params":["0x1234", "\u0074rue"]},
        {"jsonrpc":"2.0","id":3,"method":"eth_getBlockByNumber","params":["0x1234",  [5]]}
    ]"#;
    let reply = parse_json(&server().handle_http_body(request).1).unwrap();
    let replies = reply.as_array().unwrap();
    assert_eq!(replies.len(), 3);
    for (item, data) in replies.iter().zip([
        "invalid type: null, expected a boolean at line 2 column 6",
        "invalid type: string \"true\", expected a boolean at line 1 column 12",
        "invalid type: sequence, expected a boolean at line 1 column 2",
    ]) {
        let error = item.get_field("error").unwrap();
        assert_eq!(error.get_field("data").unwrap().as_str(), Some(data));
    }
}
