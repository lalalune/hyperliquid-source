//! Replays the interpreted #115 receipt vectors
//! (`research/work-items/RE-011-i3922-receipt-logs/receipt_vectors.jsonl`: receipt assembler
//! `0x171f7e0`, builder `0x16c1830`, receipt log map `0x17177d0`, receipt writer `0x299db20`).
//! Each receipt's `logs` member and `gasUsed` must equal the #115 output byte for byte through
//! `receipt_prefix` / `receipt_rpc_logs`; where the block is small enough to store, the whole
//! `eth_getTransactionReceipt` and `eth_getBlockReceipts` replies must equal it (for EIP-1559,
//! EIP-4844 and EIP-7702 rows `effectiveGasPrice` is supplied, every other key is derived;
//! `blobGasUsed` comes from `receipt_blob_gas_used`).

use evm_rpc::{
    format_log_json, parse_json, receipt_blob_gas_used, receipt_prefix, receipt_rpc_logs, EvmRpcServer, ExpensiveCallLimiter,
    InMemoryEvmRpcBackend, JsonVal, RpcBlock, RpcLog, RpcReceipt, RpcTransaction,
};
use global_constants::ChainName;

const VECTORS: &str =
    include_str!("../../../research/work-items/RE-011-i3922-receipt-logs/receipt_vectors.jsonl");

fn unhex(text: &str) -> Vec<u8> {
    (0..text.len()).step_by(2).map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap()).collect()
}

fn fixed<const N: usize>(text: &str) -> [u8; N] {
    unhex(text).try_into().unwrap()
}

fn u64_field(v: &JsonVal, key: &str) -> u64 {
    v.get_field(key).and_then(JsonVal::as_u64_strict).unwrap()
}

/// The text of one member value (`"logs":[...]` or `"gasUsed":"0x.."`) in a writer output.
fn member<'a>(json: &'a str, key: &str) -> &'a str {
    let start = json.find(&format!("\"{key}\":")).unwrap_or_else(|| panic!("{key} in {json}")) + key.len() + 3;
    let rest = &json[start..];
    let end = if rest.starts_with('[') {
        let mut depth = 0;
        rest.char_indices()
            .find(|&(_, c)| {
                depth += (c == '[') as i32 - (c == ']') as i32;
                depth == 0
            })
            .unwrap()
            .0
            + 1
    } else {
        rest[1..].find('"').unwrap() + 2
    };
    &rest[..end]
}

/// Stored logs carry deliberately wrong locator fields: the reply must rebuild them.
fn stored_log(log: &JsonVal) -> RpcLog {
    let text = |key| log.get_field(key).and_then(JsonVal::as_str).unwrap().to_owned();
    RpcLog {
        block_number: 0xdead,
        block_hash: [0xee; 32],
        tx_hash: None,
        tx_index: 0xdead,
        log_index: 0xdead,
        address: fixed(&text("address")),
        topics: log
            .get_field("topics")
            .and_then(JsonVal::as_array)
            .unwrap()
            .iter()
            .map(|t| fixed(t.as_str().unwrap()))
            .collect(),
        data: unhex(&text("data")),
        block_timestamp: None,
        removed: true,
    }
}

struct Vector {
    name: String,
    block_hash: [u8; 32],
    number: u64,
    timestamp: u64,
    rows: Vec<(u64, u64, bool, Vec<RpcLog>)>,
    receipts: Vec<(u64, JsonVal)>,
    tx_type: u8,
    sender: [u8; 20],
    to: Option<[u8; 20]>,
    nonce: u64,
    /// Legacy and EIP-2930 gas price; `None` for the other types (the store keeps no fee fields).
    gas_price: Option<u64>,
    /// EIP-4844 blob hash count; `None` for other types and for the layout probe whose
    /// transaction word `+0x08` is nonzero (the builder's 16-byte tag test at `0x16c191d` fails).
    blobs: Option<u64>,
}

fn vectors() -> Vec<Vector> {
    VECTORS
        .lines()
        .map(|line| {
            let row = parse_json(line).expect("vector JSON");
            let input = row.get_field("input").unwrap();
            let block = input.get_field("block").unwrap();
            let rows = input
                .get_field("rows")
                .and_then(JsonVal::as_array)
                .unwrap()
                .iter()
                .map(|r| {
                    let logs: Vec<RpcLog> = r
                        .get_field("logs")
                        .and_then(JsonVal::as_array)
                        .map(|l| l.iter().map(stored_log).collect())
                        .unwrap_or_default();
                    let count = r.get_field("log_count").and_then(JsonVal::as_u64_strict).unwrap_or(logs.len() as u64);
                    let success = !matches!(r.get_field("success"), Some(JsonVal::Bool(false)));
                    (u64_field(r, "cumulative"), count, success, logs)
                })
                .collect();
            let indexes: Vec<u64> = match input.get_field("indexes").and_then(JsonVal::as_array) {
                Some(list) => list.iter().map(|i| i.as_u64_strict().unwrap()).collect(),
                None => vec![u64_field(input, "index")],
            };
            let receipts = row.get_field("receipts").and_then(JsonVal::as_array).unwrap().to_vec();
            let tx = input.get_field("tx");
            let tx_str = |key| tx.and_then(|t| t.get_field(key));
            let kind = tx_str("kind").and_then(JsonVal::as_str).unwrap_or("legacy");
            let tx_type = ["legacy", "eip2930", "eip1559", "eip4844", "eip7702"]
                .iter()
                .position(|k| *k == kind)
                .unwrap() as u8;
            let priced = tx_type <= 1;
            let word8 = tx_str("word8").and_then(JsonVal::as_u64_strict).unwrap_or(0);
            let to = match tx_str("to") {
                Some(JsonVal::Null) => None,
                Some(v) => Some(fixed(v.as_str().unwrap())),
                None => Some([0x33; 20]),
            };
            Vector {
                tx_type,
                sender: input.get_field("sender").and_then(JsonVal::as_str).map_or([0x5a; 20], fixed),
                to,
                nonce: tx_str("nonce").and_then(JsonVal::as_u64_strict).unwrap_or(0),
                gas_price: priced
                    .then(|| tx_str("gas_price").and_then(JsonVal::as_u64_strict).unwrap_or(1_000_000_000)),
                blobs: (tx_type == 3 && word8 == 0)
                    .then(|| tx_str("blobs").and_then(JsonVal::as_u64_strict).unwrap()),
                name: row.get_field("name").and_then(JsonVal::as_str).unwrap().to_owned(),
                block_hash: fixed(block.get_field("hash").and_then(JsonVal::as_str).unwrap()),
                number: u64_field(block, "number"),
                timestamp: u64_field(block, "timestamp"),
                rows,
                receipts: indexes.into_iter().zip(receipts).collect(),
            }
        })
        .collect()
}

fn tx_hash(index: u64) -> [u8; 32] {
    [0x10 + index as u8; 32]
}

fn receipt(v: &Vector, index: u64) -> RpcReceipt {
    let (cumulative, _, success, logs) = &v.rows[index as usize];
    RpcReceipt {
        tx_hash: tx_hash(index),
        block_hash: v.block_hash,
        block_number: v.number,
        tx_index: index,
        status: *success as u8,
        gas_used: 0xdead,
        blob_gas_used: v.blobs.map(|n| receipt_blob_gas_used(n).expect("blob count below 2^47")),
        blob_gas_price: None,
        cumulative_gas_used: *cumulative,
        logs: logs.clone(),
        tx_type: v.tx_type,
    }
}

fn outcome(r: &JsonVal) -> &str {
    r.get_field("outcome").and_then(JsonVal::as_str).unwrap()
}

fn want(r: &JsonVal) -> &str {
    r.get_field("json").and_then(JsonVal::as_str).unwrap()
}

#[test]
fn receipt_logs_and_gas_match_the_interpreted_builder() {
    let mut replayed = 0;
    let mut overflows = 0;
    let mut blob_overflows = 0;
    let mut differences = Vec::new();
    for v in vectors() {
        let rows: Vec<(u64, u64)> = v.rows.iter().map(|r| (r.0, r.1)).collect();
        for (index, out) in &v.receipts {
            let Some((prior, first)) = receipt_prefix(*index, &rows) else {
                assert_eq!(outcome(out), "halt: add-overflow", "{}", v.name);
                overflows += 1;
                continue;
            };
            if v.blobs.is_some_and(|n| receipt_blob_gas_used(n).is_none()) {
                assert_eq!(outcome(out), "halt: mul-overflow", "{}", v.name);
                blob_overflows += 1;
                continue;
            }
            assert_eq!(outcome(out), "ok", "{}", v.name);
            let r = receipt(&v, *index);
            let logs = receipt_rpc_logs(&r, v.timestamp, first);
            let got = format!("[{}]", logs.iter().map(format_log_json).collect::<Vec<_>>().join(","));
            let gas = format!("\"{:#x}\"", r.cumulative_gas_used.saturating_sub(prior));
            if got != member(want(out), "logs") || gas != member(want(out), "gasUsed") {
                differences.push(format!("{} #{index}:\n  got  {got} {gas}\n  want {}", v.name, want(out)));
            }
            replayed += 1;
        }
    }
    assert!(differences.is_empty(), "{}", differences.join("\n"));
    assert_eq!((replayed, overflows, blob_overflows), (27, 1, 1));
}

#[test]
fn receipt_replies_follow_the_interpreted_builder() {
    let mut replies = 0;
    for v in vectors().into_iter().filter(|v| {
        v.rows.iter().all(|r| r.1 <= 8) && v.receipts.iter().all(|(_, out)| outcome(out) == "ok")
    }) {
        let mut backend = InMemoryEvmRpcBackend::new(ChainName::Mainnet);
        let hashes: Vec<[u8; 32]> = (0..v.rows.len() as u64).map(tx_hash).collect();
        backend.insert_block(RpcBlock {
            number: v.number,
            hash: v.block_hash,
            parent_hash: [0; 32],
            timestamp: v.timestamp,
            is_big_block: false,
            gas_limit: 30_000_000,
            gas_used: 0,
            base_fee_per_gas: 1,
            blob_gas_used: None,
            excess_blob_gas: None,
            tx_hashes: hashes.clone(),
            system_transactions: Vec::new(),
        });
        for index in 0..v.rows.len() as u64 {
            let mut r = receipt(&v, index);
            if r.logs.is_empty() {
                // rows whose logs the vector gives only as a count
                r.logs = (0..v.rows[index as usize].1)
                    .map(|_| stored_log(&parse_json(r#"{"address":"00000000000000000000000000000000000000ff","topics":[],"data":""}"#).unwrap()))
                    .collect();
            }
            // EIP-1559, EIP-4844 and EIP-7702 rows: the store keeps the effective price
            // (assumption), so the #115 value is supplied; every other key is derived.
            let effective = v.receipts.iter().find(|(i, _)| *i == index).map(|(_, out)| {
                let text = member(want(out), "effectiveGasPrice");
                u64::from_str_radix(&text[3..text.len() - 1], 16).unwrap()
            });
            let tx = RpcTransaction {
                hash: r.tx_hash,
                block_hash: v.block_hash,
                block_number: v.number,
                tx_index: index,
                from: v.sender,
                to: v.to,
                value: 0,
                gas: 21_000,
                gas_price: v.gas_price.or(effective).unwrap_or(1_000_000_000),
                nonce: v.nonce,
                input: Vec::new(),
            };
            backend.insert_tx_and_receipt(tx, r);
        }
        let mut srv = EvmRpcServer::new(backend, ExpensiveCallLimiter::new(4, 4, 5.0, 5.0));
        for (index, out) in &v.receipts {
            let body = format!(
                r#"{{"jsonrpc":"2.0","id":1,"method":"eth_getTransactionReceipt","params":["0x{}"]}}"#,
                format!("{:02x}", 0x10 + *index as u8).repeat(32)
            );
            let (_, reply) = srv.handle_http_body(body.as_bytes());
            assert_eq!(reply, format!(r#"{{"jsonrpc":"2.0","id":1,"result":{}}}"#, want(out)), "{} #{index}", v.name);
            replies += 1;
        }
        if v.receipts.len() > 1 {
            let body = format!(
                r#"{{"jsonrpc":"2.0","id":1,"method":"eth_getBlockReceipts","params":["{:#x}"]}}"#,
                v.number
            );
            let (_, reply) = srv.handle_http_body(body.as_bytes());
            let all: Vec<&str> = v.receipts.iter().map(|(_, out)| want(out)).collect();
            assert_eq!(reply, format!(r#"{{"jsonrpc":"2.0","id":1,"result":[{}]}}"#, all.join(",")), "{}", v.name);
            replies += 1;
        }
    }
    assert_eq!(replies, 27);
}

#[test]
fn blob_gas_used_follows_the_builder_shift_and_overflow_test() {
    // 0x16c196d shl $0x11; 0x16c1963 shr $0x2f / jne 0x16c338c (multiply overflow panic).
    assert_eq!(receipt_blob_gas_used(0), Some(0));
    assert_eq!(receipt_blob_gas_used(1), Some(0x20000));
    assert_eq!(receipt_blob_gas_used(6), Some(0xc0000));
    assert_eq!(receipt_blob_gas_used((1 << 47) - 1), Some(0xffff_ffff_fffe_0000));
    assert_eq!(receipt_blob_gas_used(1 << 47), None);
    assert_eq!(receipt_blob_gas_used(u64::MAX), None);
}
