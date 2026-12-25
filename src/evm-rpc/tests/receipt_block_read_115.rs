//! Replays the interpreted #115 receipt block-read error
//! (`research/work-items/RE-011-i3922-receipt-block-read/convert_vectors.jsonl`: the converter
//! `0x1705060` run on store error `0x27` with reader error 0 and a height). A stored transaction
//! and receipt whose height has no stored block must reply that error for
//! `eth_getTransactionReceipt`; a block stored at the height is read whatever the receipt's
//! block hash says (#115 reads by height only).

use evm_rpc::{
    invalid_block_height, parse_json, EvmRpcServer, ExpensiveCallLimiter, InMemoryEvmRpcBackend, JsonVal, RpcBlock,
    RpcReceipt, RpcTransaction,
};
use global_constants::ChainName;

const VECTORS: &str =
    include_str!("../../../research/work-items/RE-011-i3922-receipt-block-read/convert_vectors.jsonl");
const HASH: [u8; 32] = [0x10; 32];
const QUERY: &str = r#"{"jsonrpc":"2.0","id":1,"method":"eth_getTransactionReceipt","params":["0x1010101010101010101010101010101010101010101010101010101010101010"]}"#;

fn backend(height: u64, block: Option<(u64, [u8; 32])>) -> InMemoryEvmRpcBackend {
    let mut backend = InMemoryEvmRpcBackend::new(ChainName::Mainnet);
    if let Some((number, hash)) = block {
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
            tx_hashes: vec![HASH],
            system_transactions: Vec::new(),
        });
    }
    backend.insert_tx_and_receipt(
        RpcTransaction {
            hash: HASH,
            block_hash: [0xbb; 32],
            block_number: height,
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
            tx_hash: HASH,
            block_hash: [0xbb; 32],
            block_number: height,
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

fn reply(backend: InMemoryEvmRpcBackend) -> String {
    let mut srv = EvmRpcServer::new(backend, ExpensiveCallLimiter::new(4, 4, 5.0, 5.0));
    srv.handle_http_body(QUERY.as_bytes()).1
}

#[test]
fn missing_block_replies_the_interpreted_error() {
    let mut checked = 0;
    for line in VECTORS.lines() {
        let row = parse_json(line).expect("vector JSON");
        let input = row.get_field("input").unwrap();
        // Reader error 1 (the archive daily limit) has no store counterpart here.
        if input.get_field("tag").and_then(JsonVal::as_u64_strict) != Some(0) {
            continue;
        }
        let height = input.get_field("value").and_then(JsonVal::as_u64_strict).unwrap();
        let code: i64 = match row.get_field("code") {
            Some(JsonVal::Number(text)) => text.parse().unwrap(),
            other => panic!("code {other:?}"),
        };
        let message = row.get_field("message").and_then(JsonVal::as_str).unwrap();
        let error = invalid_block_height(height);
        assert_eq!((i64::from(error.code), error.message.as_str()), (code, message));
        // Another height is stored; the transaction's own is not.
        let other = height.wrapping_add(1);
        assert_eq!(
            reply(backend(height, Some((other, [0xbb; 32])))),
            format!(r#"{{"jsonrpc":"2.0","id":1,"error":{{"code":{code},"message":"{message}"}}}}"#),
            "{line}"
        );
        checked += 1;
    }
    assert_eq!(checked, 4);
}

#[test]
fn the_block_is_read_by_height_alone() {
    let stored = reply(backend(12, Some((12, [0xcc; 32]))));
    assert!(stored.contains(r#""result":{"type":"0x0""#), "{stored}");
    assert!(stored.contains(r#""effectiveGasPrice":"0x9""#), "{stored}");
    let unknown = reply(InMemoryEvmRpcBackend::new(ChainName::Mainnet));
    assert_eq!(unknown, r#"{"jsonrpc":"2.0","id":1,"result":null}"#);
}

#[test]
fn position_and_both_rows_must_exist() {
    const NULL: &str = r#"{"jsonrpc":"2.0","id":1,"result":null}"#;
    let store = backend(12, Some((12, [0xcc; 32])));
    for index in [1, u64::MAX] {
        let mut out_of_range = store.clone();
        out_of_range.transactions.get_mut(&HASH).unwrap().tx_index = index;
        assert_eq!(reply(out_of_range), NULL);
    }
    let mut missing_position = store.clone();
    missing_position.transactions.remove(&HASH);
    assert_eq!(reply(missing_position), NULL);

    let mut missing_row = store;
    missing_row.receipts.remove(&HASH);
    assert_eq!(reply(missing_row), NULL);

    // A known position triggers the block read before either index check.
    let mut missing_block = backend(12, None);
    missing_block.transactions.get_mut(&HASH).unwrap().tx_index = u64::MAX;
    missing_block.receipts.clear();
    let error = invalid_block_height(12);
    assert_eq!(
        reply(missing_block),
        format!(r#"{{"jsonrpc":"2.0","id":1,"error":{{"code":{},"message":"{}"}}}}"#, error.code, error.message)
    );
}
