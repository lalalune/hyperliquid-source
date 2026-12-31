//! Per-entry comparisons. The Python caller supplies only the collector calls
//! actually reached by the scan. Outer archive skips do not count as calls.
use super::*;
use serde_json::{json, Value};
use std::cell::Cell;
use std::fmt::Write;

thread_local! { pub static READS: Cell<usize> = const { Cell::new(0) }; }

fn position(v: &Value) -> Option<Tag> {
    match v.as_str() {
        Some("earliest") => Some(Tag::Earliest),
        Some("latest") => Some(Tag::Latest),
        Some(_) => panic!("unsupported fixture tag"),
        None => v.as_u64().map(Tag::Number),
    }
}

fn byte(v: &Value) -> u8 {
    v.as_u64().unwrap().try_into().unwrap()
}

fn raw(s: &str) -> Hash {
    assert_eq!(s.len(), 64);
    std::array::from_fn(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
}

fn hex(data: &[u8]) -> String {
    let mut out = String::new();
    for b in data {
        write!(out, "{b:02x}").unwrap();
    }
    out
}

fn keys<const N: usize>(v: &Value, offset: u8) -> FilterSet<[u8; N]> {
    FilterSet {
        set: v
            .as_array()
            .into_iter()
            .flatten()
            .map(|n| [byte(n) + offset; N])
            .collect(),
        seed: 0,
        blooms: OnceLock::new(),
    }
}

fn filter(input: &Value) -> Filter {
    Filter {
        bounds: match input["hash"].as_str() {
            Some(s) => Bounds::Hash(raw(s)),
            None => Bounds::Range {
                from: position(&input["from"]),
                to: position(&input["to"]),
            },
        },
        addresses: keys(&input["addresses"], 0xa0),
        topics: std::array::from_fn(|i| keys(&input["topics"][i], 0x70)),
    }
}

fn signed<const N: usize>(hash: Hash) -> Signed<N> {
    let mut body = [0; N];
    body[..32].copy_from_slice(&hash);
    Signed {
        body,
        hash: OnceLock::new(),
    }
}

fn block(number: u64, spec: &Value) -> (Block, Vec<Receipt>) {
    let receipts: Vec<_> = spec["receipts"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|logs| Receipt {
            gas: 0,
            status: true,
            kind: 0,
            logs: logs
                .as_array()
                .unwrap()
                .iter()
                .map(|v| Entry {
                    address: [byte(&v["address"]) + 0xa0; 20],
                    topics: v["topics"]
                        .as_array()
                        .into_iter()
                        .flatten()
                        .map(|n| [byte(n) + 0x70; 32])
                        .collect(),
                    data: vec![0x55; v["data"].as_u64().unwrap_or(0) as usize].into(),
                })
                .collect(),
        })
        .collect();
    let count = spec["txs"].as_u64().unwrap_or(receipts.len() as u64);
    let transactions = (0..count)
        .map(|idx| {
            let mut hash = [0x7a; 32];
            hash[16..24].copy_from_slice(&number.to_be_bytes());
            hash[24..].copy_from_slice(&idx.to_be_bytes());
            match (number + idx) % 5 {
                0 => Transaction::Legacy(signed(hash)),
                1 => Transaction::Access(signed(hash)),
                2 => Transaction::Dynamic(signed(hash)),
                3 => Transaction::Blob(signed(hash)),
                _ => Transaction::Authorization(signed(hash)),
            }
        })
        .collect();
    let hash = spec["hash"]
        .as_str()
        .map(raw)
        .unwrap_or_else(|| number.to_be_bytes().repeat(4).try_into().unwrap());
    (
        Block {
            fixture: hash,
            prefix: [0; 64],
            middle: [0; 2],
            tail: [0; 24],
            number,
            timestamp: spec["timestamp"].as_u64().unwrap_or(1_700_000_000 + number),
            cached: OnceCell::with_value(hash),
            transactions,
        },
        receipts,
    )
}

fn output(row: &Log) -> Value {
    json!({
        "block_number":row.block_number, "block_timestamp":row.block_timestamp,
        "log_index":row.log_index, "transaction_index":row.transaction_index,
        "block_hash":row.block_hash.as_ref().map(|v|hex(v)),
        "transaction_hash":row.transaction_hash.as_ref().map(|v|hex(v)),
        "address":hex(&row.inner.address),
        "data_len":row.inner.data.len(),
        "topics":row.inner.topics.iter().map(|v|hex(v)).collect::<Vec<_>>(),
        "removed":u8::from(row.removed)
    })
}

#[test]
fn per_block_results() {
    let expected = std::fs::read_to_string("calls.jsonl").unwrap();
    let scans = std::fs::read_to_string("scan_vectors.jsonl").unwrap();
    assert_eq!(expected.lines().count(), 34);
    assert_eq!(scans.lines().count(), 34);
    let (mut calls, mut logs, mut errors, mut reads) = (0, 0, 0, 0);
    for (events, poll) in expected.lines().zip(scans.lines()) {
        let trace: Value = serde_json::from_str(events).unwrap();
        let result: Value = serde_json::from_str(poll).unwrap();
        assert_eq!(trace["name"], result["name"]);
        let input = &result["input"];
        let f = filter(input);
        let mut out = vec![];
        let mut budget = LIMIT;
        for event in trace["events"].as_array().unwrap() {
            calls += 1;
            let n = event["number"].as_u64().unwrap();
            let (block, receipts) = block(n, &input["blocks"][n.to_string()]);
            let prefix = out.len();
            assert_eq!(event["before"], budget);
            assert_eq!(event["prefix"], prefix);
            READS.set(0);
            match collect(&mut out, &mut budget, &f, &block, &receipts, false) {
                Ok(()) => assert_eq!(event["tag"], 40),
                Err(RangeReadError::Oversize(e)) => {
                    let err = e.downcast_ref::<SizeError>().unwrap();
                    assert_eq!(event["tag"], 36);
                    let Code::Server(number) = err.code else {
                        panic!("wrong error code")
                    };
                    assert_eq!(result["code"], number);
                    assert_eq!(result["message"], err.message.as_ref());
                    assert_eq!(result["data"], err.data.as_ref().unwrap().get());
                    errors += 1;
                }
                _ => panic!("unexpected result"),
            }
            let current: Vec<_> = out[prefix..].iter().map(output).collect();
            assert_eq!(event["rows"], Value::Array(current), "{}", trace["name"]);
            assert_eq!(event["after"], budget);
            assert_eq!(event["hash_reads"], READS.get());
            reads += READS.get();
            logs += out.len() - prefix;
        }
    }
    assert_eq!((calls, logs, errors, reads), (100, 95, 4, 89));
}

#[test]
fn missing_transaction_and_later_failure() {
    let (b, rs) = block(
        7,
        &json!({"txs":0, "receipts":[[{"address":1,"topics":[1],"data":2},{"address":2}]]}),
    );
    let mut out = vec![];
    let mut budget = 326;
    assert!(matches!(
        collect(&mut out, &mut budget, &filter(&json!({})), &b, &rs, true),
        Err(RangeReadError::Oversize(_))
    ));
    assert_eq!(budget, 0);
    assert_eq!(out.len(), 1);
    assert_eq!(out[0].transaction_hash, None);
    assert!(out[0].removed);
    assert_ne!(out[0].inner.topics.as_ptr(), rs[0].logs[0].topics.as_ptr());
    assert_eq!(out[0].inner.data.as_ptr(), rs[0].logs[0].data.as_ptr());
    drop(rs);
    assert_eq!(&out[0].inner.data[..], &[0x55, 0x55]);
}


#[test]
fn lazy_header_and_transaction_cache() {
    let (mut b, _) = block(6, &json!({"txs": 5, "receipts": []}));
    b.cached = OnceCell::new();
    assert_eq!(b.hash(), b.fixture);
    b.fixture.fill(0);
    assert_ne!(b.hash(), b.fixture);
    for (i, tx) in b.transactions.iter().enumerate() {
        let first = tx.hash();
        assert_eq!(&first[24..], &(i as u64).to_be_bytes());
        assert!(std::ptr::eq(first, tx.hash()));
    }
}
