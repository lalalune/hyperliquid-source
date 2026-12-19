//! Replays the interpreted #115 `eth_getLogs` poll vectors
//! (`research/work-items/RE-011-i3922-get-logs-limits/vectors.jsonl`, poll `0x2a2cb70`) through
//! `EvmRpcServer`: the five set limits, bound resolution, the reversed-range and span checks,
//! the range charge and the permit threshold, with the target's error codes and messages.

use evm_rpc::{
    parse_json, EvmRpcServer, ExpensiveCallLimiter, InMemoryEvmRpcBackend, JsonVal, RpcBlock,
};
use global_constants::ChainName;

const VECTORS: &str =
    include_str!("../../../research/work-items/RE-011-i3922-get-logs-limits/vectors.jsonl");
/// The head the interpreter's `0x2a06710` hook returns.
const HEAD: u64 = 1_000_000;

fn block(number: u64, hash: [u8; 32]) -> RpcBlock {
    RpcBlock {
        number,
        hash,
        parent_hash: [0; 32],
        timestamp: 0,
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

fn number(value: &JsonVal) -> u64 {
    value.as_u64_strict().expect("integer")
}

/// A JSON block bound: an integer becomes a hex quantity, a string is a tag.
fn bound(value: &JsonVal) -> String {
    match value {
        JsonVal::Str(tag) => format!("\"{tag}\""),
        other => format!("\"{:#x}\"", number(other)),
    }
}

/// Position 0 is the address set and 1..=4 the topic positions. The interpreter only sets the
/// `items` words; the five checks are identical, so the order of the native tables is not needed.
fn filter_json(input: &JsonVal) -> Option<String> {
    let mut members = Vec::new();
    if let Some(sets) = input.get_field("sets").and_then(JsonVal::as_array) {
        let counts: Vec<u64> = sets.iter().map(number).collect();
        if counts.iter().any(|&n| n > 5_000) {
            return None; // not expressible as a request
        }
        let many = |n: u64, width: usize| {
            let items: Vec<String> = (0..n).map(|k| format!("\"0x{k:0width$x}\"")).collect();
            format!("[{}]", items.join(","))
        };
        if counts[0] > 0 {
            members.push(format!("\"address\":{}", many(counts[0], 40)));
        }
        let topics: Vec<String> = counts[1..]
            .iter()
            .map(|&n| if n == 0 { "null".to_owned() } else { many(n, 64) })
            .collect();
        members.push(format!("\"topics\":[{}]", topics.join(",")));
    }
    if let Some(hash) = input.get_field("hash").and_then(JsonVal::as_str) {
        members.push(format!("\"blockHash\":\"0x{hash}\""));
    }
    for (key, name) in [("from", "fromBlock"), ("to", "toBlock")] {
        match input.get_field(key) {
            None | Some(JsonVal::Null) => {}
            Some(value) => members.push(format!("\"{name}\":{}", bound(value))),
        }
    }
    Some(format!("{{{}}}", members.join(",")))
}

fn server(input: &JsonVal, permits: usize) -> EvmRpcServer {
    let mut backend = InMemoryEvmRpcBackend::new(ChainName::Mainnet);
    backend.insert_block(block(HEAD, [0xee; 32]));
    // The scan after the admission reads every block of the range in chunks of five and fails
    // on a missing one (RE-011-i3922-get-logs-scan); these vectors stop before the scan, so the
    // archive holds every block their ranges reach.
    for n in (0..=1_100).chain(HEAD + 5..=HEAD + 6) {
        let mut hash = [0xbb; 32];
        hash[..8].copy_from_slice(&n.to_be_bytes());
        backend.insert_block(block(n, hash));
    }
    if let Some(JsonVal::Object(hashes)) = input.get_field("hashes") {
        for (hex, n) in hashes {
            let mut hash = [0u8; 32];
            for (i, byte) in hash.iter_mut().enumerate() {
                *byte = u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).unwrap();
            }
            backend.hash_to_number.insert(hash, number(n));
        }
    }
    backend.reject_log_range_charges =
        matches!(input.get_field("charge_rejects"), Some(JsonVal::Bool(true)));
    EvmRpcServer::new(backend, ExpensiveCallLimiter::new(1, permits, 1.0, 1.0))
}

fn call(srv: &mut EvmRpcServer, filter: &str) -> JsonVal {
    let body = format!(r#"{{"jsonrpc":"2.0","id":1,"method":"eth_getLogs","params":[{filter}]}}"#);
    let (_, reply) = srv.handle_http_body(body.as_bytes());
    parse_json(&reply).expect("reply JSON")
}

fn error_of(reply: &JsonVal) -> Option<(i64, String)> {
    let error = reply.get_field("error")?;
    let code = match error.get_field("code") {
        Some(JsonVal::Number(text)) => text.parse().unwrap(),
        other => panic!("code {other:?}"),
    };
    Some((code, error.get_field("message").and_then(JsonVal::as_str).unwrap().to_owned()))
}

#[test]
fn get_logs_matches_the_interpreted_poll() {
    let mut replayed = 0;
    let mut differences = Vec::new();
    for line in VECTORS.lines() {
        let row = parse_json(line).expect("vector JSON");
        let name = row.get_field("name").and_then(JsonVal::as_str).unwrap().to_owned();
        let input = row.get_field("input").unwrap();
        let outcome = row.get_field("outcome").and_then(JsonVal::as_str).unwrap();
        let polled = number(row.get_field("permit_polls").unwrap()) == 1;
        let Some(filter) = filter_json(input) else {
            assert_eq!(name, "set-u64-max");
            continue;
        };
        // The native permit answer: pending and acquired both lead to the scan here.
        let permit_rejected = input.get_field("permit").and_then(JsonVal::as_str) == Some("rejected");
        let mut srv = server(input, if permit_rejected { 0 } else { 1 });
        let reply = call(&mut srv, &filter);
        let expected = (outcome == "error").then(|| {
            let Some(JsonVal::Number(code)) = row.get_field("code") else { panic!("{name}: code") };
            let message = row.get_field("message").and_then(JsonVal::as_str).unwrap();
            (code.parse::<i64>().unwrap(), message.to_owned())
        });
        if error_of(&reply) != expected {
            differences.push(format!("{name}: {:?} != {expected:?}", error_of(&reply)));
        }
        let charge = match row.get_field("charge") {
            Some(JsonVal::Number(n)) => vec![n.parse::<u64>().unwrap()],
            _ => Vec::new(),
        };
        if srv.backend.log_range_charges != charge {
            differences.push(format!("{name}: charges {:?} != {charge:?}", srv.backend.log_range_charges));
        }
        // Without a permit to give, only vectors whose poll asked for one fail, and they fail
        // as a rejected permit does.
        if outcome != "error" {
            let mut starved = server(input, 0);
            let got = error_of(&call(&mut starved, &filter));
            let want = polled.then(|| (-32005, "rate limited".to_owned()));
            if got != want {
                differences.push(format!("{name}: no permit {got:?} != {want:?}"));
            }
        }
        replayed += 1;
    }
    assert!(differences.is_empty(), "{differences:#?}");
    assert_eq!(replayed, 47);
}
