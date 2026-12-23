//! Replays the #115 by-hash block handlers for a known hash whose block cannot be read
//! (`research/work-items/RE-011-i3922-block-hash-missing`): `eth_getBlockByHash` (`0x2a23350`),
//! `eth_getSystemTxsByBlockHash` (`0x2a28300`), `eth_getBlockTransactionCountByHash`
//! (`0x2a28c80`) and `eth_getTransactionByBlockHashAndIndex` (`0x2a29760`). Each looks the hash
//! up through `0x2698b20`: anything but Some is the handler's None result (`null`); Some(n) is
//! read as `Number(n)` by the same awaits as the by-number methods, so a block missing at `n`
//! replies the converter's -32603 `invalid block height: n` (vectors of
//! RE-011-i3922-receipt-block-read).

use evm_rpc::{
    parse_json, EvmRpcServer, ExpensiveCallLimiter, InMemoryEvmRpcBackend, JsonVal, RpcBlock, RpcTransaction,
};
use global_constants::ChainName;

const VECTORS: &str =
    include_str!("../../../research/work-items/RE-011-i3922-receipt-block-read/convert_vectors.jsonl");
const HEAD: u64 = 5;
const TX: [u8; 32] = [0x10; 32];
const MISSING: [u8; 32] = [0x77; 32];
const UNKNOWN: [u8; 32] = [0x66; 32];
const NULL: &str = r#"{"jsonrpc":"2.0","id":1,"result":null}"#;

fn block_hash(number: u64) -> [u8; 32] {
    [number as u8 | 0x80; 32]
}

fn backend(heights: &[u64]) -> InMemoryEvmRpcBackend {
    let mut backend = InMemoryEvmRpcBackend::new(ChainName::Mainnet);
    for &number in heights {
        backend.insert_block(RpcBlock {
            number,
            hash: block_hash(number),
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
        block_hash: block_hash(HEAD),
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

fn hex(hash: &[u8; 32]) -> String {
    hash.iter().map(|b| format!("{b:02x}")).collect()
}

/// (method, params after the block hash)
const METHODS: [(&str, &str); 5] = [
    ("eth_getBlockByHash", ",false"),
    ("eth_getBlockByHash", ",true"),
    ("eth_getSystemTxsByBlockHash", ""),
    ("eth_getBlockTransactionCountByHash", ""),
    ("eth_getTransactionByBlockHashAndIndex", r#","0x0""#),
];

#[test]
fn known_hash_without_block_replies_the_interpreted_error() {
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
        // The hash index knows the hash; the height has no stored block (below or above the head).
        let mut store = backend(&[2, HEAD]);
        store.hash_to_number.insert(MISSING, height);
        for (method, rest) in METHODS {
            let params = format!(r#"["0x{}"{rest}]"#, hex(&MISSING));
            assert_eq!(call(&store, method, &params), error(code, message), "{method} {line}");
            checked += 1;
        }
    }
    assert_eq!(checked, 20);
}

#[test]
fn unknown_hash_is_null_and_known_block_replies() {
    let store = backend(&[HEAD]);
    for (method, rest) in METHODS {
        assert_eq!(call(&store, method, &format!(r#"["0x{}"{rest}]"#, hex(&UNKNOWN))), NULL, "{method}");
        let reply = call(&store, method, &format!(r#"["0x{}"{rest}]"#, hex(&block_hash(HEAD))));
        assert!(reply.contains(r#""result":"#) && !reply.contains(r#""result":null"#), "{method}: {reply}");
    }
    let count = format!(r#"["0x{}"]"#, hex(&block_hash(HEAD)));
    assert_eq!(call(&store, "eth_getBlockTransactionCountByHash", &count), r#"{"jsonrpc":"2.0","id":1,"result":"0x1"}"#);
}

/// The outer poll 0x2d0ab90 decodes the hash (0x2d0fc60) and the index (0x2d10750) before it
/// calls the handler (0x2d0af16): a bad index is -32602 even for a known hash without a block.
#[test]
fn index_is_decoded_before_the_lookup() {
    let mut store = backend(&[HEAD]);
    store.hash_to_number.insert(MISSING, 9);
    let bad = call(&store, "eth_getTransactionByBlockHashAndIndex", &format!(r#"["0x{}","0xzz"]"#, hex(&MISSING)));
    assert!(bad.contains(r#""code":-32602"#), "{bad}");
    let past = format!(r#"["0x{}","0x1"]"#, hex(&block_hash(HEAD)));
    assert_eq!(call(&store, "eth_getTransactionByBlockHashAndIndex", &past), NULL);
}
