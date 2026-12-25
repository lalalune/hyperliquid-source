//! Replays the #115 block-at read `0x2a0bf50` as the three other by-number handlers await it
//! (`research/work-items/RE-011-i3922-block-number-siblings`):
//! `eth_getBlockTransactionCountByNumber` (`0x2a29310` -> `0x2a0c2d0`),
//! `eth_getSystemTxsByBlockNumber` (`0x2a288e0` -> `0x2a0b970`) and
//! `eth_getTransactionByBlockNumberAndIndex` (`0x2a29d30` -> `0x2a0c920`). A height with no
//! readable block replies the converter's -32603 `invalid block height: N` (vectors of
//! RE-011-i3922-receipt-block-read); `pending` replies `null` without a read.

use evm_rpc::{
    parse_json, EvmRpcServer, ExpensiveCallLimiter, InMemoryEvmRpcBackend, JsonVal, RpcBlock, RpcTransaction,
};
use global_constants::ChainName;

const VECTORS: &str =
    include_str!("../../../research/work-items/RE-011-i3922-receipt-block-read/convert_vectors.jsonl");
const HEAD: u64 = 5;
const TX: [u8; 32] = [0x10; 32];
const NULL: &str = r#"{"jsonrpc":"2.0","id":1,"result":null}"#;

fn backend(heights: &[u64]) -> InMemoryEvmRpcBackend {
    let mut backend = InMemoryEvmRpcBackend::new(ChainName::Mainnet);
    for &number in heights {
        backend.insert_block(RpcBlock {
            number,
            hash: [number as u8 | 0x80; 32],
            parent_hash: [0; 32],
            timestamp: 0x6000_0000,
            is_big_block: false,
            gas_limit: 30_000_000,
            gas_used: 21_000,
            base_fee_per_gas: 7,
            blob_gas_used: None,
            excess_blob_gas: None,
            tx_hashes: if number == HEAD { vec![TX] } else { Vec::new() },
            system_transactions: Vec::new(),
        });
    }
    backend.transactions.insert(TX, RpcTransaction {
        hash: TX,
        block_hash: [HEAD as u8 | 0x80; 32],
        block_number: HEAD,
        tx_index: 0,
        from: [0x5a; 20],
        to: Some([0x33; 20]),
        value: 0,
        gas: 21_000,
        gas_price: 9,
        nonce: 0,
        input: Vec::new(),
        dynamic_fee: None,
        blob_count: None,
    });
    backend
}

fn call(backend: &InMemoryEvmRpcBackend, method: &str, params: &str) -> String {
    let mut srv = EvmRpcServer::new(backend.clone(), ExpensiveCallLimiter::new(4, 4, 5.0, 5.0));
    let body = format!(r#"{{"jsonrpc":"2.0","id":1,"method":"{method}","params":{params}}}"#);
    srv.handle_http_body(body.as_bytes()).1
}

fn error(code: i64, message: &str) -> String {
    format!(r#"{{"jsonrpc":"2.0","id":1,"error":{{"code":{code},"message":"{message}"}}}}"#)
}

/// (method, params after the block selector)
const METHODS: [(&str, &str); 3] = [
    ("eth_getBlockTransactionCountByNumber", ""),
    ("eth_getSystemTxsByBlockNumber", ""),
    ("eth_getTransactionByBlockNumberAndIndex", r#","0x0""#),
];

#[test]
fn missing_height_replies_the_interpreted_error() {
    let mut checked = 0;
    for line in VECTORS.lines() {
        let row = parse_json(line).expect("vector JSON");
        let input = row.get_field("input").unwrap();
        if input.get_field("tag").and_then(JsonVal::as_u64_strict) != Some(0) {
            continue;
        }
        let height = input.get_field("value").and_then(JsonVal::as_u64_strict).unwrap();
        let code: i64 = match row.get_field("code") {
            Some(JsonVal::Number(text)) => text.parse().unwrap(),
            other => panic!("code {other:?}"),
        };
        let message = row.get_field("message").and_then(JsonVal::as_str).unwrap();
        // Heights 0 and 1 lie below the head, the other two above it; neither is stored.
        let store = backend(&[2, HEAD]);
        for (method, rest) in METHODS {
            assert_eq!(call(&store, method, &format!(r#"["{height:#x}"{rest}]"#)), error(code, message), "{method} {line}");
            checked += 1;
        }
    }
    assert_eq!(checked, 12);
}

#[test]
fn named_tags_and_pending() {
    let store = backend(&[HEAD]);
    for (method, rest) in METHODS {
        assert_eq!(call(&store, method, &format!(r#"["pending"{rest}]"#)), NULL, "{method}");
        assert_eq!(
            call(&store, method, &format!(r#"["earliest"{rest}]"#)),
            error(-32603, "invalid block height: 0"),
            "{method}"
        );
        assert_eq!(call(&store, method, &format!(r#"["0x6"{rest}]"#)), error(-32603, "invalid block height: 6"), "{method}");
        for tag in ["latest", "safe", "finalized", "0x5"] {
            let reply = call(&store, method, &format!(r#"["{tag}"{rest}]"#));
            assert!(reply.contains(r#""result":"#) && !reply.contains(r#""result":null"#), "{method} {tag}: {reply}");
        }
    }
    assert_eq!(call(&store, "eth_getBlockTransactionCountByNumber", r#"["latest"]"#), r#"{"jsonrpc":"2.0","id":1,"result":"0x1"}"#);
}

/// The index is decoded with the request (0x2d07e10 -> 0x2d10750) before the block is read, so
/// a bad index is -32602 even when the block is missing; a present block with an index past its
/// transactions stays null.
#[test]
fn index_is_decoded_before_the_read() {
    let store = backend(&[HEAD]);
    let bad = call(&store, "eth_getTransactionByBlockNumberAndIndex", r#"["0x9","0xzz"]"#);
    assert!(bad.contains(r#""code":-32602"#), "{bad}");
    assert_eq!(call(&store, "eth_getTransactionByBlockNumberAndIndex", r#"["0x5","0x1"]"#), NULL);
}

#[test]
fn named_number_visitors() {
    let state = backend(&[0, HEAD]);
    for (method, _) in &METHODS[..2] {
        for selector in ["latest", "earliest", "pending", "0x5", "0x4"] {
            let named = format!(r#"{{"extra":[{{"number":false}}],"numb\u0065r":"{selector}","tail":0}}"#);
            let positional = format!(r#"["{selector}"]"#);
            assert_eq!(call(&state, method, &named), call(&state, method, &positional),
                       "{method} {selector}");
        }
    }
}

#[test]
fn named_number_rejections() {
    let state = backend(&[HEAD]);
    for (method, _) in &METHODS[..2] {
        for params in [
            r#"{}"#, r#"{"Number":"latest"}"#, r#"{"blockNumber":"latest"}"#,
            r#"{"number":"latest","numb\u0065r":"pending"}"#,
            r#"{"number":false}"#, r#"{"number":null}"#, r#"{"number":"unknown"}"#,
        ] {
            assert!(call(&state, method, params).contains(r#""code":-32602"#), "{method} {params}");
        }
    }
}

const HASH_METHODS: [&str; 4] = [
    "eth_getBlockTransactionCountByHash",
    "eth_getSystemTxsByBlockHash",
    "eth_getTransactionByHash",
    "eth_getTransactionReceipt",
];

#[test]
fn named_hash_visitors() {
    let state = backend(&[HEAD]);
    for method in HASH_METHODS {
        for octet in ["85", "10", "ff"] {
            let hash = format!("0x{}", octet.repeat(32));
            let positional = call(&state, method, &format!(r#"["{hash}"]"#));
            assert!(positional.contains(r#""result":"#), "{positional}");
            let named = format!(r#"{{"extra":[{{"hash":false}}],"ha\u0073h":"{hash}","tail":0}}"#);
            assert_eq!(call(&state, method, &named), positional, "{method} {hash}");
        }
    }
}

#[test]
fn named_hash_rejections() {
    let state = backend(&[HEAD]);
    let hash = "85".repeat(32);
    for method in HASH_METHODS {
        for params in [
            format!(r#"{{"Hash":"{hash}"}}"#),
            format!(r#"{{"blockHash":"{hash}"}}"#),
            format!(r#"{{"hash":"{hash}","ha\u0073h":"{hash}"}}"#),
            format!(r#"{{"hash":"{hash}00"}}"#),
            r#"{"hash":null}"#.into(),
            r#"{"hash":"0x01"}"#.into(),
            "{}".into(),
        ] {
            assert!(call(&state, method, &params).contains(r#""code":-32602"#), "{method} {params}");
        }
    }
}

#[test]
fn hash_array_order_and_width() {
    let mut state = backend(&[HEAD]);
    let ordered = std::array::from_fn(|i| (i * 255 / 31) as u8);
    state.hash_to_number.insert(ordered, HEAD);
    for method in HASH_METHODS {
        for bytes in [ordered, TX, [0x85; 32], [0xff; 32]] {
            let hex = bytes.iter().map(|b| format!("{b:02x}")).collect::<String>();
            let expected = call(&state, method, &format!(r#"["0x{hex}"]"#));
            if method == HASH_METHODS[0] && bytes == ordered {
                assert_eq!(expected, r#"{"jsonrpc":"2.0","id":1,"result":"0x1"}"#);
            }
            for params in [format!("[{bytes:?}]"), format!(r#"{{"hash":{bytes:?}}}"#)] {
                assert_eq!(call(&state, method, &params), expected, "{method} {params}");
            }
        }
    }
}

#[test]
fn hash_array_rejections() {
    let state = backend(&[HEAD]);
    let mut cases = vec![vec![], vec!["0"; 31], vec!["0"; 33]];
    for (index, value) in [(0, "-1"), (31, "256"), (7, "-0"), (8, "1.0"), (9, "1e0"),
                           (10, "null"), (11, "false"), (12, r#""1""#), (13, "[]")] {
        let mut bytes = vec!["0"; 32];
        bytes[index] = value;
        cases.push(bytes);
    }
    for bytes in cases {
        let array = format!("[{}]", bytes.join(","));
        for method in HASH_METHODS {
            for params in [format!("[{array}]"), format!(r#"{{"hash":{array}}}"#)] {
                assert!(call(&state, method, &params).contains(r#""code":-32602"#), "{method} {params}");
            }
        }
    }
}

#[test]
fn hash_array_probe_cursor() {
    let state = backend(&[HEAD]);
    for method in HASH_METHODS {
        let byte = if method == HASH_METHODS[0] || method == HASH_METHODS[1] { 133 } else { 16 };
        let prefix = vec![byte.to_string(); 32].join(",");
        let expected = call(&state, method, &format!("[[{prefix}]]"));
        assert!(expected.contains(r#""result":"#));
        for tail in ["256", "-1", "-0", "1.0", "2e2", "null", "true", "false", r#""7""#, r#""a\"b""#,
                     "0", "255", "[]", "{}", "null,0", "256,false"] {
            let array = format!("[{prefix}, \n{tail}\t ]");
            for params in [format!("[{array}]"), format!(r#"{{"hash":{array}}}"#)] {
                let actual = call(&state, method, &params);
                if matches!(tail, "0" | "255" | "[]" | "{}" | "null,0" | "256,false") {
                    assert!(actual.contains(r#""code":-32602"#), "{method} {params} {actual}");
                } else {
                    assert_eq!(actual, expected, "{method} {params}");
                }
            }
        }
    }
}
