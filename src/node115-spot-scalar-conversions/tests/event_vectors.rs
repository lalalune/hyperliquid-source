//! Vectors from the machine replay of node #115 (SHA-256 a6e2897c...5301): the
//! event body 0x2d301b0 with the VecDeque search 0x24cd630 from its own bytes,
//! and the clock block [0x2d36d3d, 0x2d36ddf). Producer and evidence:
//! research/work-items/RE-004-node115-spot-quantity-event-replay/verify.py.
//! Column `calls` lists the stubbed calls after the lookup, including the
//! removal 0x2d2d020 that follows a conversion.

use node115_spot_scalar_conversions::indexed::{LinkTable, batch_output};
use node115_spot_scalar_conversions::{
    Decimals, QuantityContinuation, QuantityEffect, SideTwoEvent, SideTwoRing, SideTwoStore,
    side_two_scalars,
};

const EVENTS: &str = include_str!("event_vectors.tsv");
const CLOCKS: &str = include_str!("clock_vectors.tsv");

// Every converter input carries pair 0, so conversion always succeeds.
const PAIRS: [[u64; 2]; 1] = [[0, 1]];
const TOKENS: [Decimals; 2] = [
    Decimals {
        field_48: 2,
        field_49: 6,
    },
    Decimals {
        field_48: 1,
        field_49: 4,
    },
];

fn hex(text: &str) -> u64 {
    u64::from_str_radix(text, 16).unwrap()
}

fn value(index: usize, w48: u64, w56: u64) -> [u8; 104] {
    let mut bytes = [0; 104];
    for (j, byte) in bytes.iter_mut().enumerate() {
        *byte = (0x11 * (index + 1) + 3 * j) as u8;
    }
    bytes[..8].fill(0);
    bytes[48..56].copy_from_slice(&w48.to_le_bytes());
    bytes[56..64].copy_from_slice(&w56.to_le_bytes());
    bytes
}

fn other_words(index: usize) -> (u64, u64) {
    ((0x4848 << 48) | index as u64, (0x5656 << 48) | index as u64)
}

fn rows(text: &str) -> Vec<[u8; 648]> {
    if text == "-" {
        return Vec::new();
    }
    let mut first = 0;
    text.split(';')
        .enumerate()
        .map(|(i, row)| {
            let f: Vec<&str> = row.split(':').collect();
            let key = if i > 0 && f[0] == "=" {
                first
            } else {
                hex(f[0])
            };
            if i == 0 {
                first = key;
            }
            let mut bytes = [0; 648];
            for (offset, word) in [(600, key), (608, hex(f[1])), (616, hex(f[2]))] {
                bytes[offset..offset + 8].copy_from_slice(&word.to_le_bytes());
            }
            bytes
        })
        .collect()
}

/// Keys, selected index and the store laid out before the event.
fn store_of(f: &[&str]) -> (Vec<u64>, Option<usize>, SideTwoStore) {
    let [start, stride, count]: [&str; 3] = f[2].split(':').collect::<Vec<_>>().try_into().unwrap();
    let (start, stride, count) = (hex(start), hex(stride), count.parse::<usize>().unwrap());
    let keys: Vec<u64> = (0..count as u64).map(|i| start + stride * i).collect();
    let sel = (f[7] != "-").then(|| f[7].parse::<usize>().unwrap());
    let entries = keys.iter().enumerate().map(|(i, &k)| {
        let (w48, w56) = match sel {
            Some(s) if s == i => (hex(f[8]), hex(f[9])),
            _ => other_words(i),
        };
        (k, value(i, w48, w56))
    });
    let store = match f[0] {
        "ring" => SideTwoStore::Ring(entries.collect::<SideTwoRing>()),
        _ => SideTwoStore::Tree(entries.collect()),
    };
    (keys, sel, store)
}

/// Replays one vector; `Err` names the first disagreement.
fn check(line: &str) -> Result<&str, String> {
    let f: Vec<&str> = line.split('\t').collect();
    let (keys, sel, mut store) = store_of(&f);
    let words = |i: usize| match sel {
        Some(s) if s == i => (hex(f[8]), hex(f[9])),
        _ => other_words(i),
    };
    let (lookup, tag, word) = (hex(f[3]), f[4].parse::<u16>().unwrap(), hex(f[5]));
    let effect = store
        .event_quantities(lookup, tag, word, &rows(f[6]), &PAIRS, &TOKENS)
        .map_err(|stop| format!("unexpected stop {stop:?}"))?;
    let after = (f[11] != "-").then(|| (hex(f[11]), hex(f[12])));
    match (f[10], &effect, sel, after) {
        ("missing", QuantityEffect::Missing, None, None) => {}
        ("bypass", QuantityEffect::Bypassed, Some(_), Some(_)) => {}
        ("accumulate", QuantityEffect::Accumulated, Some(_), Some(_)) => {}
        ("convert", QuantityEffect::Converted(scalars), Some(s), Some((a48, a56))) => {
            let bytes = value(s, a48, a56);
            let input: &[u8; 64] = bytes[..64].try_into().unwrap();
            if Ok(scalars) != side_two_scalars(input, &PAIRS, &TOKENS).as_ref() {
                return Err("converted a different input".into());
            }
        }
        (route, _, _, _) => return Err(format!("route {route} but model {effect:?}")),
    }
    for (i, &key) in keys.iter().enumerate() {
        let (w48, w56) = match (sel, after) {
            (Some(s), Some(post)) if s == i => post,
            _ => words(i),
        };
        if *store.selected(key).ok_or("entry vanished")? != value(i, w48, w56) {
            return Err(format!("entry {i} differs after the event"));
        }
    }
    Ok(f[10])
}

fn data(text: &str) -> impl Iterator<Item = &str> {
    text.lines().filter(|l| !l.starts_with('#')).skip(1)
}

#[test]
fn event_quantities_match_machine_replay() {
    let mut routes = std::collections::BTreeMap::new();
    for (n, line) in data(EVENTS).enumerate() {
        let route = check(line).unwrap_or_else(|e| panic!("vector {n}: {e}\n{line}"));
        *routes.entry(route).or_insert(0) += 1;
    }
    let total: usize = routes.values().sum();
    assert_eq!(total, 2048);
    assert!(routes.len() == 4, "{routes:?}");
}

#[test]
fn corrupted_expectations_are_rejected() {
    // Each perturbation must make some vector of its route fail.
    let lines: Vec<&str> = data(EVENTS).collect();
    let perturb = |line: &str, column: usize, text: &str| {
        let mut f: Vec<&str> = line.split('\t').collect();
        f[column] = text;
        f.join("\t")
    };
    let mut rejected = [0usize; 4];
    for line in &lines {
        let f: Vec<&str> = line.split('\t').collect();
        let flips = match f[10] {
            "accumulate" => vec![(11, format!("{:x}", hex(f[11]) ^ 1))],
            "bypass" => vec![(10, "convert".to_string())],
            "convert" => vec![
                (10, "bypass".to_string()),
                (12, format!("{:x}", hex(f[12]) ^ 1)),
            ],
            _ => vec![(10, "accumulate".to_string())],
        };
        for (column, text) in flips {
            if check(&perturb(line, column, &text)).is_err() {
                let slot = ["accumulate", "bypass", "convert", "missing"]
                    .iter()
                    .position(|r| *r == f[10])
                    .unwrap();
                rejected[slot] += 1;
            }
        }
    }
    assert!(rejected.iter().all(|&n| n > 0), "{rejected:?}");
}

#[test]
fn converted_route_removes_like_machine_replay() {
    // #115 calls 0x2d2d020 (owner, account, key) only after a conversion,
    // once its tag-4 record is pushed. The removal body is not replayed.
    let mut removed = 0;
    for (n, line) in data(EVENTS).enumerate() {
        let f: Vec<&str> = line.split('\t').collect();
        let (keys, sel, mut store) = store_of(&f);
        let rows = rows(f[6]);
        let event = SideTwoEvent {
            account: [0; 20],
            key: hex(f[3]),
            tag: f[4].parse().unwrap(),
            word: hex(f[5]),
            rows: &rows,
        };
        let (_, next) = store
            .schedule_quantities(event, &PAIRS, &TOKENS, [[0; 12]; 3], &mut Vec::new())
            .unwrap();
        let native = f[15].split(',').any(|call| call == "remove");
        match next {
            QuantityContinuation::ConvertedRemoval(result) => {
                assert!(native, "vector {n}: no native removal\n{line}");
                let s = sel.unwrap();
                let removed_value = result.unwrap_or_else(|e| panic!("vector {n}: {e}")).value;
                assert_eq!(removed_value, value(s, hex(f[8]), hex(f[9])), "vector {n}");
                assert!(store.selected(keys[s]).is_none(), "vector {n}: key kept");
                removed += 1;
            }
            other => assert!(!native, "vector {n}: native removal, model {other:?}\n{line}"),
        }
    }
    assert_eq!(removed, 333);
}

#[test]
fn batch_clock_matches_machine_replay() {
    let mut record = [0; 64];
    record[..2].copy_from_slice(&0x1a2u16.to_le_bytes());
    let tokens = LinkTable::<2> {
        rows: &[],
        seeds: [0; 2],
        controls: &[],
        buckets: &[],
    };
    let sides = LinkTable::<3> {
        rows: &[],
        seeds: [0; 2],
        controls: &[],
        buckets: &[],
    };
    let mut count = 0;
    for line in data(CLOCKS) {
        let f: Vec<u64> = line.split('\t').map(hex).collect();
        let clock = [f[0] as u32, f[1] as u32, f[2] as u32];
        let output = batch_output(&record, &PAIRS, &TOKENS, &tokens, &sides, clock, [0; 20])
            .unwrap()
            .unwrap();
        assert_eq!(output.timestamp_ms, f[3], "{line}");
        count += 1;
    }
    assert_eq!(count, 2048);
}
