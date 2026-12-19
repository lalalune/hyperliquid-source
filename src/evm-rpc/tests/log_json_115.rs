//! Replays the interpreted #115 `Vec<Log>` JSON vectors
//! (`research/work-items/RE-011-i3922-log-json/log_json_vectors.jsonl`: sequence writer
//! `0x25bd2a0`, Log writer `0x299e070`) through `format_log_json`, byte for byte: key set and
//! order, the omitted `blockTimestamp`, a `null` transaction hash, quantity and hex encodings
//! and `removed`. Then one `eth_getLogs` reply through `EvmRpcServer` carries the block
//! header timestamp and `removed: false` as the #115 collector `0x16bffa0` sets them.

use evm_rpc::{
    format_log_json, parse_json, EvmRpcServer, ExpensiveCallLimiter, InMemoryEvmRpcBackend,
    JsonVal, RpcBlock, RpcLog,
};
use global_constants::ChainName;

const VECTORS: &str =
    include_str!("../../../research/work-items/RE-011-i3922-log-json/log_json_vectors.jsonl");

/// Inputs the Rust `RpcLog` cannot express: absent block hash, number and indexes (the #115
/// collector always sets them) and jsonrpsee's bounded reply buffer.
const NOT_EXPRESSIBLE: [&str; 2] = ["all-options-none", "bounded-buffer-overflow"];

fn unhex(text: &str) -> Vec<u8> {
    (0..text.len()).step_by(2).map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap()).collect()
}

fn fixed<const N: usize>(text: &str) -> [u8; N] {
    unhex(text).try_into().unwrap()
}

fn opt_u64(log: &JsonVal, key: &str) -> Option<u64> {
    log.get_field(key).and_then(|v| v.as_u64_strict())
}

fn rpc_log(log: &JsonVal) -> RpcLog {
    let text = |key| log.get_field(key).and_then(JsonVal::as_str).map(str::to_owned);
    RpcLog {
        block_number: opt_u64(log, "blockNumber").unwrap(),
        block_hash: fixed(&text("blockHash").unwrap()),
        tx_hash: text("transactionHash").map(|h| fixed(&h)),
        tx_index: opt_u64(log, "transactionIndex").unwrap(),
        log_index: opt_u64(log, "logIndex").unwrap(),
        address: fixed(&text("address").unwrap()),
        topics: log
            .get_field("topics")
            .and_then(JsonVal::as_array)
            .unwrap()
            .iter()
            .map(|t| fixed(t.as_str().unwrap()))
            .collect(),
        data: unhex(&text("data").unwrap()),
        block_timestamp: opt_u64(log, "blockTimestamp"),
        removed: matches!(log.get_field("removed"), Some(JsonVal::Bool(true))),
    }
}

#[test]
fn log_json_matches_the_interpreted_writer() {
    let mut replayed = 0;
    let mut differences = Vec::new();
    for line in VECTORS.lines() {
        let row = parse_json(line).expect("vector JSON");
        let name = row.get_field("name").and_then(JsonVal::as_str).unwrap();
        if NOT_EXPRESSIBLE.contains(&name) {
            continue;
        }
        assert_eq!(row.get_field("outcome").and_then(JsonVal::as_str), Some("ok"), "{name}");
        let logs = row.get_field("input").and_then(|i| i.get_field("logs")).and_then(JsonVal::as_array).unwrap();
        let got = format!("[{}]", logs.iter().map(|l| format_log_json(&rpc_log(l))).collect::<Vec<_>>().join(","));
        let want = row.get_field("json").and_then(JsonVal::as_str).unwrap();
        if got != want {
            differences.push(format!("{name}:\n  got  {got}\n  want {want}"));
        }
        replayed += 1;
    }
    assert!(differences.is_empty(), "{}", differences.join("\n"));
    assert_eq!(replayed, 14);
}

#[test]
fn get_logs_reply_carries_the_header_timestamp_and_removed_false() {
    let mut backend = InMemoryEvmRpcBackend::new(ChainName::Mainnet);
    let hash = [0x55; 32];
    backend.insert_block(RpcBlock {
        number: 7,
        hash,
        parent_hash: [0; 32],
        timestamp: 0x6553_f107,
        is_big_block: false,
        gas_limit: 0,
        gas_used: 0,
        base_fee_per_gas: 0,
        blob_gas_used: None,
        excess_blob_gas: None,
        tx_hashes: Vec::new(),
        system_transactions: Vec::new(),
    });
    backend.logs = vec![RpcLog {
        block_number: 7,
        block_hash: hash,
        tx_hash: None,
        tx_index: 1,
        log_index: 0,
        address: [0xa1; 20],
        topics: vec![[0x71; 32]],
        data: vec![0x01, 0xab],
        block_timestamp: None,
        removed: false,
    }];
    let mut srv = EvmRpcServer::new(backend, ExpensiveCallLimiter::new(1, 1, 1.0, 1.0));
    let (_, reply) = srv.handle_http_body(
        br#"{"jsonrpc":"2.0","id":1,"method":"eth_getLogs","params":[{"fromBlock":"0x7","toBlock":"0x7"}]}"#,
    );
    let want = format!(
        r#"{{"jsonrpc":"2.0","id":1,"result":[{{"address":"0x{a}","topics":["0x{t}"],"data":"0x01ab","blockHash":"0x{h}","blockNumber":"0x7","blockTimestamp":"0x6553f107","transactionHash":null,"transactionIndex":"0x1","logIndex":"0x0","removed":false}}]}}"#,
        a = "a1".repeat(20),
        t = "71".repeat(32),
        h = "55".repeat(32),
    );
    assert_eq!(reply, want);
}
