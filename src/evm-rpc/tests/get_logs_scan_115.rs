//! Replays the interpreted #115 `eth_getLogs` scan vectors
//! (`research/work-items/RE-011-i3922-get-logs-scan/scan_vectors.jsonl`: poll `0x2a2cb70` from
//! `0x2a2d637`, collector `0x16bffa0`, predicate `0x1450ad0`) through `EvmRpcServer`: address and
//! positional topic matching, block, receipt and log order, the `blockHash` and `earliest`
//! block checks, a missing block in a chunk, and the 1 MiB response budget with its error.

use evm_rpc::{
    parse_json, EvmRpcServer, ExpensiveCallLimiter, InMemoryEvmRpcBackend, JsonVal, RpcBlock,
    RpcLog,
};
use global_constants::ChainName;

const VECTORS: &str =
    include_str!("../../../research/work-items/RE-011-i3922-get-logs-scan/scan_vectors.jsonl");

/// Vectors whose inputs the in-memory store cannot express: header blooms, a terminating row,
/// a pending archive read, the permit's time budget and a receipt without a transaction.
const NOT_EXPRESSIBLE: [&str; 7] = [
    "zero-bloom-skips-block",
    "terminator-row-ends-chunk",
    "store-pending",
    "timeout-second-chunk",
    "timeout-just-below",
    "timeout-first-chunk-zero-budget",
    "receipt-without-tx",
];

fn number(value: &JsonVal) -> u64 {
    value.as_u64_strict().expect("integer")
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn unhex32(text: &str) -> [u8; 32] {
    let mut out = [0u8; 32];
    for (i, byte) in out.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&text[2 * i..2 * i + 2], 16).unwrap();
    }
    out
}

// The interpreter's synthetic values (scan.py `address`, `topic`, `block_hash`, `tx_hash`).
fn address(n: u64) -> [u8; 20] {
    [0xa0 + n as u8; 20]
}

fn topic(n: u64) -> [u8; 32] {
    [0x70 + n as u8; 32]
}

fn block_hash(n: u64) -> [u8; 32] {
    let mut out = [0u8; 32];
    for chunk in out.chunks_mut(8) {
        chunk.copy_from_slice(&n.to_be_bytes());
    }
    out
}

fn tx_hash(n: u64, index: u64) -> [u8; 32] {
    let mut out = [0x7a; 32];
    out[16..24].copy_from_slice(&n.to_be_bytes());
    out[24..].copy_from_slice(&index.to_be_bytes());
    out
}

fn block(number: u64, hash: [u8; 32], timestamp: u64) -> RpcBlock {
    RpcBlock {
        number,
        hash,
        parent_hash: [0; 32],
        timestamp,
        is_big_block: false,
        gas_limit: 0,
        gas_used: 0,
        base_fee_per_gas: 0,
        blob_gas_used: None,
        excess_blob_gas: None,
        tx_hashes: Vec::new(),
        system_transactions: Vec::new(),
    }
}

fn numbers(value: Option<&JsonVal>) -> Vec<u64> {
    value.and_then(JsonVal::as_array).map(|items| items.iter().map(number).collect()).unwrap_or_default()
}

fn server(input: &JsonVal) -> EvmRpcServer {
    let mut backend = InMemoryEvmRpcBackend::new(ChainName::Mainnet);
    let mut logs = Vec::new();
    if let Some(JsonVal::Object(blocks)) = input.get_field("blocks") {
        for (key, spec) in blocks {
            let n: u64 = key.parse().unwrap();
            let hash = spec.get_field("hash").and_then(JsonVal::as_str).map_or(block_hash(n), unhex32);
            // scan.py puts the header timestamp (row +0x238) at 1_700_000_000 + n unless given.
            let timestamp = spec.get_field("timestamp").map_or(1_700_000_000 + n, number);
            backend.insert_block(block(n, hash, timestamp));
            let receipts = spec.get_field("receipts").and_then(JsonVal::as_array).unwrap();
            let mut log_index = 0;
            for (tx_index, receipt) in receipts.iter().enumerate() {
                for log in receipt.as_array().unwrap() {
                    logs.push(RpcLog {
                        block_number: n,
                        block_hash: hash,
                        tx_hash: Some(tx_hash(n, tx_index as u64)),
                        tx_index: tx_index as u64,
                        log_index,
                        address: address(number(log.get_field("address").unwrap())),
                        topics: numbers(log.get_field("topics")).into_iter().map(topic).collect(),
                        data: vec![0; number(log.get_field("data").unwrap()) as usize],
                        block_timestamp: None,
                        removed: false,
                    });
                    log_index += 1;
                }
            }
        }
    }
    // Stored out of order: the scan, not the store, gives block and log order.
    logs.reverse();
    backend.logs = logs;
    if let Some(JsonVal::Object(hashes)) = input.get_field("hashes") {
        for (text, n) in hashes {
            backend.hash_to_number.insert(unhex32(text), number(n));
        }
    }
    let permits = usize::from(input.get_field("permit").and_then(JsonVal::as_str) != Some("rejected"));
    EvmRpcServer::new(backend, ExpensiveCallLimiter::new(1, permits, 1.0, 1.0))
}

fn bound(value: &JsonVal) -> String {
    match value {
        JsonVal::Str(tag) => format!("\"{tag}\""),
        other => format!("\"{:#x}\"", number(other)),
    }
}

fn filter_json(input: &JsonVal) -> String {
    let mut members = Vec::new();
    let addresses: Vec<String> =
        numbers(input.get_field("addresses")).into_iter().map(|a| format!("\"0x{}\"", hex(&address(a)))).collect();
    if !addresses.is_empty() {
        members.push(format!("\"address\":[{}]", addresses.join(",")));
    }
    if let Some(positions) = input.get_field("topics").and_then(JsonVal::as_array) {
        let positions: Vec<String> = positions
            .iter()
            .map(|p| {
                let set: Vec<String> =
                    numbers(Some(p)).into_iter().map(|t| format!("\"0x{}\"", hex(&topic(t)))).collect();
                if set.is_empty() { "null".to_owned() } else { format!("[{}]", set.join(",")) }
            })
            .collect();
        members.push(format!("\"topics\":[{}]", positions.join(",")));
    }
    if let Some(hash) = input.get_field("hash").and_then(JsonVal::as_str) {
        members.push(format!("\"blockHash\":\"0x{hash}\""));
    }
    for (key, name) in [("from", "fromBlock"), ("to", "toBlock")] {
        if let Some(value) = input.get_field(key) {
            members.push(format!("\"{name}\":{}", bound(value)));
        }
    }
    format!("{{{}}}", members.join(","))
}

fn text(value: Option<&JsonVal>) -> String {
    match value {
        Some(JsonVal::Str(s)) => s.clone(),
        Some(JsonVal::Number(n)) => n.clone(),
        other => format!("{other:?}"),
    }
}

/// One log as (address, topics, data length, block, log index, tx index, tx hash, block hash,
/// block timestamp, removed).
fn reply_log(log: &JsonVal) -> String {
    let field = |key| text(log.get_field(key));
    let topics: Vec<String> = log.get_field("topics").and_then(JsonVal::as_array).unwrap().iter().map(|t| text(Some(t))).collect();
    let data = field("data");
    let quantity = |key| u64::from_str_radix(field(key).trim_start_matches("0x"), 16).unwrap();
    format!(
        "{} {:?} {} {} {} {} {} {} {} {}",
        field("address"),
        topics,
        (data.len() - 2) / 2,
        quantity("blockNumber"),
        quantity("logIndex"),
        quantity("transactionIndex"),
        field("transactionHash"),
        field("blockHash"),
        quantity("blockTimestamp"),
        match log.get_field("removed") {
            Some(JsonVal::Bool(removed)) => removed.to_string(),
            other => format!("{other:?}"),
        },
    )
}

fn vector_log(log: &JsonVal) -> String {
    let field = |key| text(log.get_field(key));
    let topics: Vec<String> = log.get_field("topics").and_then(JsonVal::as_array).unwrap().iter().map(|t| format!("0x{}", text(Some(t)))).collect();
    format!(
        "0x{} {:?} {} {} {} {} 0x{} 0x{} {} {}",
        field("address"),
        topics,
        field("data_len"),
        field("block_number"),
        field("log_index"),
        field("transaction_index"),
        field("transaction_hash"),
        field("block_hash"),
        field("block_timestamp"),
        field("removed") != "0",
    )
}

#[test]
fn get_logs_results_match_the_interpreted_scan() {
    let mut replayed = 0;
    let mut differences = Vec::new();
    for line in VECTORS.lines() {
        let row = parse_json(line).expect("vector JSON");
        let name = row.get_field("name").and_then(JsonVal::as_str).unwrap().to_owned();
        if NOT_EXPRESSIBLE.contains(&name.as_str()) {
            continue;
        }
        let input = row.get_field("input").unwrap();
        let mut srv = server(input);
        let body = format!(
            r#"{{"jsonrpc":"2.0","id":1,"method":"eth_getLogs","params":[{}]}}"#,
            filter_json(input)
        );
        let (_, reply) = srv.handle_http_body(body.as_bytes());
        let reply = parse_json(&reply).expect("reply JSON");
        match row.get_field("outcome").and_then(JsonVal::as_str).unwrap() {
            "logs" => {
                let got: Vec<String> = match reply.get_field("result").and_then(JsonVal::as_array) {
                    Some(logs) => logs.iter().map(reply_log).collect(),
                    None => vec![format!("{reply:?}")],
                };
                let want: Vec<String> =
                    row.get_field("logs").and_then(JsonVal::as_array).unwrap().iter().map(vector_log).collect();
                if got != want {
                    differences.push(format!("{name}: {got:#?} != {want:#?}"));
                }
            }
            "error" => {
                let error = reply.get_field("error");
                let got = error.map(|e| (text(e.get_field("code")), text(e.get_field("message")), e.get_field("data").map(|d| format!("{d:?}"))));
                let want_data = row.get_field("data").and_then(JsonVal::as_str).map(|d| format!("{:?}", parse_json(d).unwrap()));
                let want = Some((text(row.get_field("code")), text(row.get_field("message")), want_data));
                if got != want {
                    differences.push(format!("{name}: {got:?} != {want:?}"));
                }
            }
            other => panic!("{name}: outcome {other}"),
        }
        replayed += 1;
    }
    assert!(differences.is_empty(), "{differences:#?}");
    assert_eq!(replayed, 27);
}
