//! Replays the #115 block-at read `0x2a0bf50` as `eth_getBlockByNumber` (`0x2a24880` ->
//! `0x2a0b330`) and `eth_getBlockReceipts` (`0x2a238e0`) await it
//! (`research/work-items/RE-011-i3922-block-number-missing`). A height with no readable block,
//! above the head or not, replies the converter's -32603 `invalid block height: N` (vectors of
//! RE-011-i3922-receipt-block-read, run in target code); `pending` replies `null` without a read;
//! `eth_getBlockReceipts` replies `null` for an unknown hash.

use evm_rpc::{
    parse_json, EvmRpcServer, ExpensiveCallLimiter, InMemoryEvmRpcBackend, JsonVal, RpcBlock, RpcReceipt,
    RpcTransaction,
};
use global_constants::ChainName;

const VECTORS: &str =
    include_str!("../../../research/work-items/RE-011-i3922-receipt-block-read/convert_vectors.jsonl");
const HEAD: u64 = 5;
const BLOCK_HASH: [u8; 32] = [0xcc; 32];
const TX: [u8; 32] = [0x10; 32];

fn backend(heights: &[u64]) -> InMemoryEvmRpcBackend {
    let mut backend = InMemoryEvmRpcBackend::new(ChainName::Mainnet);
    for &number in heights {
        let mut hash = BLOCK_HASH;
        hash[31] = number as u8;
        backend.insert_block(RpcBlock {
            number,
            hash,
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
    let mut hash = BLOCK_HASH;
    hash[31] = HEAD as u8;
    backend.insert_tx_and_receipt(
        RpcTransaction {
            hash: TX,
            block_hash: hash,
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
        },
        RpcReceipt {
            tx_hash: TX,
            block_hash: hash,
            block_number: HEAD,
            tx_index: 0,
            status: 1,
            gas_used: 21_000,
            blob_gas_price: None,
            cumulative_gas_used: 21_000,
            logs: Vec::new(),
            tx_type: 0,
        },
    );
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

const NULL: &str = r#"{"jsonrpc":"2.0","id":1,"result":null}"#;

/// The four reader-error-0 vectors: the height is the requested one, whatever the head is.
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
        let want = error(code, message);
        assert_eq!(call(&store, "eth_getBlockByNumber", &format!(r#"["{height:#x}",false]"#)), want, "{line}");
        assert_eq!(call(&store, "eth_getBlockByNumber", &format!(r#"["{height:#x}",true]"#)), want, "{line}");
        assert_eq!(call(&store, "eth_getBlockReceipts", &format!(r#"["{height:#x}"]"#)), want, "{line}");
        checked += 1;
    }
    assert_eq!(checked, 4);
}

/// One above the head is read like any other height (0x2a0bf50 never compares with the head).
#[test]
fn above_head_is_not_null() {
    let store = backend(&[HEAD]);
    let want = error(-32603, "invalid block height: 6");
    assert_eq!(call(&store, "eth_getBlockByNumber", r#"["0x6",false]"#), want);
    assert_eq!(call(&store, "eth_getBlockReceipts", r#"["0x6"]"#), want);
    let stored = call(&store, "eth_getBlockByNumber", r#"["0x5",false]"#);
    assert!(stored.contains(r#""number":"0x5""#), "{stored}");
}

/// earliest reads height 0 (0x2a0bfb5 / 0x2a23c5e); latest, safe and finalized read the head.
#[test]
fn named_tags_read_their_height() {
    let store = backend(&[HEAD]);
    let want = error(-32603, "invalid block height: 0");
    assert_eq!(call(&store, "eth_getBlockByNumber", r#"["earliest",false]"#), want);
    assert_eq!(call(&store, "eth_getBlockReceipts", r#"["earliest"]"#), want);
    for tag in ["latest", "safe", "finalized"] {
        let block = call(&store, "eth_getBlockByNumber", &format!(r#"["{tag}",false]"#));
        assert!(block.contains(r#""number":"0x5""#), "{tag}: {block}");
        let receipts = call(&store, "eth_getBlockReceipts", &format!(r#"["{tag}"]"#));
        assert!(receipts.contains(r#""result":[{"#), "{tag}: {receipts}");
    }
}

/// pending is Ok(None) before any read: 0x2a0c265 (by number) and 0x2a23f51 (receipts).
#[test]
fn pending_is_null() {
    let store = backend(&[HEAD]);
    assert_eq!(call(&store, "eth_getBlockByNumber", r#"["pending",false]"#), NULL);
    assert_eq!(call(&store, "eth_getBlockReceipts", r#"["pending"]"#), NULL);
}

/// eth_getBlockReceipts by hash: an unknown hash is null (0x2a23cc9), a known one is read.
#[test]
fn receipts_by_hash() {
    let store = backend(&[HEAD]);
    let unknown = format!(r#"["0x{}"]"#, "ab".repeat(32));
    assert_eq!(call(&store, "eth_getBlockReceipts", &unknown), NULL);
    let mut hash = BLOCK_HASH;
    hash[31] = HEAD as u8;
    let known = format!(r#"["0x{}"]"#, hash.iter().map(|b| format!("{b:02x}")).collect::<String>());
    let reply = call(&store, "eth_getBlockReceipts", &known);
    assert!(reply.contains(r#""result":[{"#), "{reply}");
}
