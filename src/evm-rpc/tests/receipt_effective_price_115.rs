//! Replays the interpreted #115 receipt `effectiveGasPrice` vectors
//! (`research/work-items/RE-011-i3922-receipt-effective-price/effective_price_vectors.jsonl`:
//! the builder `0x16c1830` price arms `0x16c306f`, `0x16c31b1`, `0x16c30e4`, `0x16c314c`,
//! `0x16c3079`, then the receipt writer `0x299db20`). Every vector's price must equal
//! `receipt_price`; where the block has a base fee (stored blocks always do) the whole
//! `eth_getTransactionReceipt` reply must equal the #115 output byte for byte.

use evm_rpc::{
    parse_json, receipt_blob_gas_used, receipt_effective_gas_price, receipt_price, DynamicFee, EvmRpcServer,
    ExpensiveCallLimiter, InMemoryEvmRpcBackend, JsonVal, RpcBlock, RpcReceipt, RpcTransaction,
};
use global_constants::ChainName;

const VECTORS: &str = include_str!(
    "../../../research/work-items/RE-011-i3922-receipt-effective-price/effective_price_vectors.jsonl"
);

fn fixed<const N: usize>(text: &str) -> [u8; N] {
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
        .collect::<Vec<_>>()
        .try_into()
        .unwrap()
}

/// JSON integers of the vectors reach 2^128 - 1; `JsonVal::Number` keeps the digits.
fn u128_field(v: &JsonVal, key: &str) -> Option<u128> {
    match v.get_field(key)? {
        JsonVal::Number(digits) => Some(digits.parse().unwrap()),
        JsonVal::Null => None,
        other => panic!("{key}: {other:?}"),
    }
}

struct Vector {
    name: String,
    tx: RpcTransaction,
    base_fee: Option<u64>,
    tx_type: u8,
    blobs: Option<u64>,
    number: u64,
    timestamp: u64,
    block_hash: [u8; 32],
    price: String,
    json: String,
}

fn vectors() -> Vec<Vector> {
    VECTORS
        .lines()
        .map(|line| {
            let row = parse_json(line).unwrap();
            let input = row.get_field("input").unwrap();
            let block = input.get_field("block").unwrap();
            let tx = input.get_field("tx").unwrap();
            let kind = tx.get_field("kind").and_then(JsonVal::as_str).unwrap();
            let tx_type =
                ["legacy", "eip2930", "eip1559", "eip4844", "eip7702"].iter().position(|k| *k == kind).unwrap() as u8;
            let out = &row.get_field("receipts").and_then(JsonVal::as_array).unwrap()[0];
            assert_eq!(out.get_field("outcome").and_then(JsonVal::as_str), Some("ok"));
            let block_hash = fixed(block.get_field("hash").and_then(JsonVal::as_str).unwrap());
            let number = u128_field(block, "number").unwrap() as u64;
            Vector {
                name: row.get_field("name").and_then(JsonVal::as_str).unwrap().to_owned(),
                tx: RpcTransaction {
                    hash: [0x10; 32],
                    block_hash,
                    block_number: number,
                    tx_index: 0,
                    from: [0x5a; 20],
                    to: Some([0x33; 20]),
                    value: 0,
                    gas: 21_000,
                    gas_price: u128_field(tx, "gas_price").unwrap_or(0),
                    nonce: 0,
                    input: Vec::new(),
                    dynamic_fee: (tx_type >= 2).then(|| DynamicFee {
                        max_fee_per_gas: u128_field(tx, "max_fee").unwrap(),
                        max_priority_fee_per_gas: u128_field(tx, "priority_fee").unwrap(),
                    }),
                },
                base_fee: u128_field(block, "base_fee").map(|b| u64::try_from(b).unwrap()),
                tx_type,
                blobs: u128_field(tx, "blobs").map(|b| b as u64),
                number,
                timestamp: u128_field(block, "timestamp").unwrap() as u64,
                block_hash,
                price: row.get_field("effectiveGasPrice").and_then(JsonVal::as_str).unwrap().to_owned(),
                json: out.get_field("json").and_then(JsonVal::as_str).unwrap().to_owned(),
            }
        })
        .collect()
}

#[test]
fn receipt_price_matches_every_interpreted_arm() {
    let mut checked = [0usize; 5];
    for v in vectors() {
        assert_eq!(format!("{:#x}", receipt_price(&v.tx, v.base_fee)), v.price, "{}", v.name);
        assert!(v.json.contains(&format!(r#""effectiveGasPrice":"{}""#, v.price)), "{}", v.name);
        checked[v.tx_type as usize] += 1;
    }
    assert_eq!(checked, [2, 1, 10, 10, 10]);
}

#[test]
fn receipt_replies_carry_the_derived_price() {
    let mut replies = 0;
    for v in vectors().into_iter().filter(|v| v.base_fee.is_some()) {
        let mut backend = InMemoryEvmRpcBackend::new(ChainName::Mainnet);
        backend.insert_block(RpcBlock {
            number: v.number,
            hash: v.block_hash,
            parent_hash: [0; 32],
            timestamp: v.timestamp,
            is_big_block: false,
            gas_limit: 30_000_000,
            gas_used: 0,
            base_fee_per_gas: v.base_fee.unwrap(),
            blob_gas_used: None,
            excess_blob_gas: None,
            tx_hashes: vec![v.tx.hash],
            system_transactions: Vec::new(),
        });
        let receipt = RpcReceipt {
            tx_hash: v.tx.hash,
            block_hash: v.block_hash,
            block_number: v.number,
            tx_index: 0,
            status: 1,
            gas_used: 0xdead,
            blob_gas_used: v.blobs.map(|n| receipt_blob_gas_used(n).unwrap()),
            blob_gas_price: None,
            cumulative_gas_used: 21_000,
            logs: Vec::new(),
            tx_type: v.tx_type,
        };
        backend.insert_tx_and_receipt(v.tx.clone(), receipt);
        let mut srv = EvmRpcServer::new(backend, ExpensiveCallLimiter::new(4, 4, 5.0, 5.0));
        let body = format!(
            r#"{{"jsonrpc":"2.0","id":1,"method":"eth_getTransactionReceipt","params":["0x{}"]}}"#,
            "10".repeat(32)
        );
        let (_, reply) = srv.handle_http_body(body.as_bytes());
        assert_eq!(reply, format!(r#"{{"jsonrpc":"2.0","id":1,"result":{}}}"#, v.json), "{}", v.name);
        replies += 1;
    }
    assert_eq!(replies, 30);
}

#[test]
fn effective_price_rule_edges() {
    // no base fee: the max fee, whatever the tip
    assert_eq!(receipt_effective_gas_price(7, u128::MAX, None), 7);
    // headroom clamped at 0 when the max fee is below the base fee: tip 0 >= 0 keeps the max fee
    assert_eq!(receipt_effective_gas_price(5, 0, Some(u64::MAX)), 5);
    // tip equal to the headroom: the max fee (equal to tip + base)
    assert_eq!(receipt_effective_gas_price(20, 10, Some(10)), 20);
    // the sum never overflows: tip < max fee - base fee
    assert_eq!(receipt_effective_gas_price(u128::MAX, u128::MAX - u128::from(u64::MAX) - 1, Some(u64::MAX)), u128::MAX - 1);
}
