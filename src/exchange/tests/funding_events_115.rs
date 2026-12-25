//! Node #115 0x51fc8f0 (called at begin_block 0x54aa26d after each
//! settlement) against `exchange::funding_events`. Vectors come from
//! research/work-items/RE-008-node115-begin-block-funding-events/events.py:
//! dex, universe (name hex:sz_decimals), sink flag, the 72-byte records
//! (asset:payment:size:rate bits:notional:user), `=>`, then `none freed`,
//! `panic` (bounds panic at 0x59610b1) or `tag 5` and the converted rows
//! (name hex:usdc bits:szi bits:rate bits:user).

use exchange::funding_events::{funding_event, FUNDING_EVENT_VARIANT};
use exchange::funding_settlement_user::{Record, Timestamp};
use node115_assets::meta::{PerpAssetMeta, PerpMeta};
use node115_assets::pdi::Pdi;
use std::num::NonZeroU32;

const VECTORS: &str = include_str!("data/funding_events_115.tsv");

fn hex(s: &str) -> Vec<u8> {
    if s == "-" {
        return vec![];
    }
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
}

fn word(s: &str) -> u64 {
    u64::from_str_radix(s, 16).unwrap()
}

fn user(s: &str) -> [u8; 20] {
    hex(s).try_into().unwrap()
}

/// The result as the target prints it, or None for a malformed line.
fn rust(line: &str) -> (String, String) {
    let (input, want) = line.split_once(" => ").unwrap();
    let f: Vec<&str> = input.split(' ').collect();
    assert_eq!(f.len(), 4, "{line}");
    let universe = if f[1] == "-" {
        vec![]
    } else {
        f[1].split(',')
            .map(|e| {
                let (n, d) = e.split_once(':').unwrap();
                PerpAssetMeta {
                    name: String::from_utf8(hex(n)).unwrap(),
                    sz_decimals: d.parse().unwrap(),
                    max_leverage: 1,
                }
            })
            .collect()
    };
    let meta = PerpMeta::new(Pdi(f[0].parse().unwrap()), universe);
    let records: Vec<Record> = if f[3] == "-" {
        vec![]
    } else {
        f[3].split(';')
            .map(|r| {
                let p: Vec<&str> = r.split(':').collect();
                Record {
                    asset: p[0].parse().unwrap(),
                    payment: word(p[1]) as i64,
                    size: word(p[2]) as i64,
                    rate: f64::from_bits(word(p[3])),
                    notional: word(p[4]) as i64,
                    user: user(p[5]),
                    time: Timestamp {
                        date_word: NonZeroU32::new(0x5453_5251).unwrap(),
                        seconds: 0x5857_5655,
                        nanos: 0x5c5b_5a59,
                    },
                }
            })
            .collect()
    };
    let got = match funding_event(f[2] == "1", &meta, &records) {
        Err(_) => "panic".to_owned(),
        Ok(None) => "none freed".to_owned(),
        Ok(Some(rows)) => {
            let rows: Vec<String> = rows
                .iter()
                .map(|r| {
                    let name: String = r.coin.bytes().map(|b| format!("{b:02x}")).collect();
                    let who: String = r.user.iter().map(|b| format!("{b:02x}")).collect();
                    format!(
                        "{}:{:016x}:{:016x}:{:016x}:{who}",
                        if name.is_empty() { "-" } else { &name },
                        r.usdc.to_bits(),
                        r.szi.to_bits(),
                        r.funding_rate.to_bits()
                    )
                })
                .collect();
            let rows = if rows.is_empty() { "-".to_owned() } else { rows.join(";") };
            format!("tag {FUNDING_EVENT_VARIANT} {rows}")
        }
    };
    (got, want.to_owned())
}

fn failures(text: &str) -> (usize, Vec<String>) {
    let mut n = 0;
    let mut failed = vec![];
    for line in text.lines() {
        let (got, want) = rust(line);
        if got != want {
            failed.push(format!("{line}\n  rust {got}"));
        }
        n += 1;
    }
    (n, failed)
}

#[test]
fn funding_events_match_the_target() {
    let (n, failed) = failures(VECTORS);
    assert_eq!(n, 50);
    assert!(failed.is_empty(), "{} of {n} differ:\n{}", failed.len(), failed.join("\n"));
}

#[test]
fn edited_funding_event_vectors_are_detected() {
    // A payment, a size, a sink flag and a panic turned into a result.
    let edits: [(usize, &str, &str); 4] = [
        (1, " 0:64:3:", " 0:65:3:"),
        (3, ":ffffffffffff63c0:", ":ffffffffffff63c1:"),
        (2, " 0 0:64:", " 1 0:64:"),
        (7, " 7:5:1:", " 7:5:0:"),
    ];
    for (row, from, to) in edits {
        let edited: Vec<String> = VECTORS
            .lines()
            .enumerate()
            .map(|(i, l)| if i == row { l.replacen(from, to, 1) } else { l.to_owned() })
            .collect();
        let (_, failed) = failures(&(edited.join("\n") + "\n"));
        assert_eq!(failed.len(), 1, "{from}");
    }
}
