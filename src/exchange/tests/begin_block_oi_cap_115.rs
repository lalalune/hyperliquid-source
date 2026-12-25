//! The step `cancel_aggressive_orders_at_oi_cap` of node #115's begin_block
//! 0x54a9c70 (0x54ab437..0x54abc85), run from the entry by
//! `research/work-items/RE-008-node115-begin-block-oi-cap-step/verify.py`.
//! Each vector gives the date (exchange time is that date at 00:00:25), the
//! bucket (period, last), the dex rows, the book rows, the at-cap answers, the
//! price answers and the collected orders, then what the target did: the
//! outcome, the bucket after, whether the step timer ran, and the calls.
use exchange::begin_block::{
    cancel_aggressive_orders_at_oi_cap, Bucket, OiCapDex, OiCapHost, OiCapStop,
};
use exchange::clock::ExchangeTime;
use std::collections::{BTreeMap, BTreeSet};
use std::num::NonZeroU64;

const VECTORS: &str = include_str!("data/begin_block_oi_cap_115.tsv");

fn hex(text: &str) -> u64 {
    u64::from_str_radix(text, 16).unwrap()
}

fn list(field: &str) -> Vec<&str> {
    if field == "-" {
        vec![]
    } else {
        field.split(',').collect()
    }
}

fn ids(field: &str) -> Vec<u64> {
    if field == "-" {
        vec![]
    } else {
        field.split('.').map(hex).collect()
    }
}

fn ids_text(ids: &[u64]) -> String {
    if ids.is_empty() {
        "-".into()
    } else {
        ids.iter()
            .map(|i| format!("{i:x}"))
            .collect::<Vec<_>>()
            .join(".")
    }
}

fn key(text: &str) -> (usize, u64) {
    let (d, a) = text.split_once(':').unwrap();
    (d.parse().unwrap(), hex(a))
}

struct Host {
    cap: BTreeSet<(usize, u64)>,
    oracle: BTreeMap<(usize, u64), u64>,
    collect: BTreeMap<(usize, u64), Vec<u64>>,
    calls: Vec<String>,
}

impl OiCapHost for Host {
    type Events = Vec<u64>;
    fn at_cap(&mut self, row: usize, asset: u64) -> bool {
        self.calls.push(format!("cap:{row}:{asset:x}"));
        self.cap.contains(&(row, asset))
    }
    fn price(&mut self, dex: usize, asset: u64) -> u64 {
        let p = self.oracle.get(&(dex, asset)).copied().unwrap_or(0);
        self.calls.push(format!("px:{dex}:{asset:x}:1={p}"));
        p
    }
    fn cancel(&mut self, dex: usize, book: u64, price: u64) -> Vec<u64> {
        let out = self.collect.get(&(dex, book)).cloned().unwrap_or_default();
        self.calls
            .push(format!("collect:{dex}:{book:x}:{price}={}", ids_text(&out)));
        out
    }
    fn publish(&mut self, dex: usize, orders: Vec<u64>) {
        self.calls
            .push(format!("cancel:{dex}={}", ids_text(&orders)));
    }
}

/// Runs of at-cap calls on one row with consecutive assets, as the script
/// writes them: `cap:row:first-last`.
fn compress(calls: &[String]) -> String {
    let mut out: Vec<String> = vec![];
    let mut run: Option<(usize, u64, u64)> = None;
    let flush = |run: Option<(usize, u64, u64)>, out: &mut Vec<String>| {
        if let Some((d, a, b)) = run {
            out.push(if a == b {
                format!("cap:{d}:{a:x}")
            } else {
                format!("cap:{d}:{a:x}-{b:x}")
            });
        }
    };
    for call in calls {
        if let Some(rest) = call.strip_prefix("cap:") {
            let (d, a) = key(rest);
            if let Some((rd, first, last)) = run {
                if rd == d && last + 1 == a {
                    run = Some((rd, first, a));
                    continue;
                }
            }
            flush(run, &mut out);
            run = Some((d, a, a));
            continue;
        }
        flush(run.take(), &mut out);
        out.push(call.clone());
    }
    flush(run, &mut out);
    if out.is_empty() {
        "-".into()
    } else {
        out.join(",")
    }
}

/// The model's columns 9.. for one vector line.
fn model(line: &str) -> String {
    let f: Vec<&str> = line.split('\t').collect();
    let date = hex(f[1]) as u32;
    let ms = ExchangeTime::from_words([date, 25, 0])
        .unwrap()
        .unix_millis();
    let mut bucket = Bucket {
        interval_ms: NonZeroU64::new(hex(f[2])).unwrap(),
        last_bucket: hex(f[3]),
    };
    let dexes: Vec<OiCapDex> = (if f[4] == "-" {
        vec![]
    } else {
        f[4].split(';').collect()
    })
    .into_iter()
    .map(|d| {
        let p: Vec<&str> = d.split('/').collect();
        OiCapDex {
            index_word: hex(p[0]),
            asset_count: hex(p[1]),
            stored_set: p[2] == "s",
            prices: ids(p[3]),
        }
    })
    .collect();
    let rows = ids(f[5]);
    let mut host = Host {
        cap: list(f[6]).into_iter().map(key).collect(),
        oracle: list(f[7])
            .into_iter()
            .map(|e| {
                let (k, v) = e.split_once('=').unwrap();
                (key(k), hex(v))
            })
            .collect(),
        collect: list(f[8])
            .into_iter()
            .map(|e| {
                let (k, v) = e.split_once('=').unwrap();
                (key(k), ids(v))
            })
            .collect(),
        calls: vec![],
    };
    let res = cancel_aggressive_orders_at_oi_cap(&mut bucket, ms, &dexes, &rows, &mut host);
    let outcome = match res {
        Ok(_) => "done",
        Err(OiCapStop::NoDex) => "nodex",
        Err(OiCapStop::AssetMul) => "asset-mul",
        Err(OiCapStop::AssetAdd) => "asset-add",
        Err(OiCapStop::BookRow) => "bookrow",
        Err(OiCapStop::Book) => "book",
        Err(OiCapStop::Dex) => "dex",
        Err(OiCapStop::Price) => "price",
    };
    // The step timer runs only when the step completes (the panics unwind).
    let entered = u8::from(res == Ok(true));
    format!(
        "{outcome}\t{:x}\t{entered}\t{}",
        bucket.last_bucket,
        compress(&host.calls)
    )
}

fn expected(line: &str) -> String {
    line.split('\t').skip(9).collect::<Vec<_>>().join("\t")
}

#[test]
fn oi_cap_step_matches_node115() {
    let lines: Vec<&str> = VECTORS.lines().collect();
    assert_eq!(lines.len(), 32);
    let mut outcomes = BTreeMap::new();
    for line in &lines {
        assert_eq!(model(line), expected(line), "{line}");
        *outcomes
            .entry(expected(line).split('\t').next().unwrap().to_string())
            .or_insert(0) += 1;
    }
    assert_eq!(outcomes["done"], 19);
    assert_eq!(outcomes.len(), 8);
}

#[test]
fn edited_vectors_fail() {
    let two = VECTORS.lines().find(|l| l.starts_with("two\t")).unwrap();
    let stored = VECTORS.lines().find(|l| l.starts_with("stored\t")).unwrap();
    let nodex = VECTORS
        .lines()
        .find(|l| l.starts_with("nodex-fire\t"))
        .unwrap();
    let edits = [
        // a cancel dropped
        two.replacen(",cancel:1=4", "", 1),
        // the stored set asks the price routine after all
        stored.replacen("\t0/3/s/", "\t0/3/o/", 1),
        // the dex check after the guard: the bucket would have moved
        nodex.replacen("\tnodex\t0\t", "\tnodex\t18cc25255a8\t", 1),
    ];
    for edited in &edits {
        assert_ne!(model(edited), expected(edited), "{edited}");
    }
}
