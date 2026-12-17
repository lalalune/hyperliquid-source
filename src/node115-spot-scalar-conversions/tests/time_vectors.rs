//! Vectors from the machine replay of node #115 (SHA-256 a6e2897c...5301):
//! 0x2d30eb0 from its entry, with the VecDeque search and the clock helpers
//! 0x15ed960, 0x162a9a0, 0x16290d0, 0x162a290 and 0x63f08e0 run from their
//! own bytes. Producer and evidence:
//! research/work-items/RE-004-node115-spot-quantity-time-replay/verify.py.

use node115_spot_scalar_conversions::{
    QuantityEffect, SideTwoAction, SideTwoEvent, SideTwoRing, SideTwoStore, side_two_times,
};

const VECTORS: &str = include_str!("time_vectors.tsv");

fn hex(text: &str) -> u64 {
    u64::from_str_radix(text, 16).unwrap()
}

fn bytes<const N: usize>(text: &str) -> [u8; N] {
    let raw: Vec<u8> = (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
        .collect();
    raw.try_into().unwrap()
}

/// Entry i holds a byte pattern; the selected entry carries the case words.
fn value(f: &[&str], i: usize, sel: usize) -> [u8; 104] {
    let mut raw = [0; 104];
    for (j, byte) in raw.iter_mut().enumerate() {
        *byte = (0x13 * (i + 1) + 5 * j) as u8;
    }
    if i == sel {
        for (at, column) in [(8, 7), (16, 8), (48, 9), (64, 10)] {
            raw[at..at + 8].copy_from_slice(&hex(f[column]).to_le_bytes());
        }
        raw[72..84].copy_from_slice(&bytes::<12>(f[5]));
    }
    raw
}

/// Replays one vector; `Err` names the first disagreement.
fn check(index: usize, line: &str) -> Result<&str, String> {
    let f: Vec<&str> = line.split('\t').collect();
    let keys: Vec<u64> = f[2].split(',').map(hex).collect();
    let sel: usize = f[3].parse().unwrap();
    let entries = keys.iter().enumerate().map(|(i, &k)| (k, value(&f, i, sel)));
    let mut store = match f[0] {
        "ring" => SideTwoStore::Ring(entries.collect::<SideTwoRing>()),
        _ => SideTwoStore::Tree(entries.collect()),
    };
    let account: [u8; 20] = std::array::from_fn(|j| (0x41 + 3 * j + index) as u8);
    let [first, context, adjusted] = side_two_times(bytes(f[5]), bytes(f[6]));
    // Tag 200 with a nonnegative word bypasses 0x2d301b0's updates.
    let event = SideTwoEvent {
        account,
        key: hex(f[4]),
        tag: 200,
        word: 0,
        rows: &[],
    };
    let (effect, action) = store
        .dispatch_quantities(event, &[], &[], first, context, adjusted)
        .map_err(|stop| format!("stop {stop:?}"))?;
    let mut expected = value(&f, sel, sel);
    if f[11] != "missing" {
        expected[72..84].copy_from_slice(&bytes::<12>(f[12]));
        expected[64..72].copy_from_slice(&bytes::<8>(f[13]));
    }
    match (f[11], &effect, &action) {
        ("missing", QuantityEffect::Missing, None) => {}
        ("signal", QuantityEffect::Bypassed, Some(SideTwoAction::Signal(p))) if *p == (1 << 63) + 2 => {}
        ("queue", QuantityEffect::Bypassed, Some(SideTwoAction::Queue(e))) if *e == bytes::<40>(f[14]) => {}
        (route, _, _) => return Err(format!("route {route} but model {effect:?} {action:?}")),
    }
    for (i, &key) in keys.iter().enumerate() {
        let want = if i == sel { expected } else { value(&f, i, sel) };
        if store.selected(key).map(|v| *v) != Some(want) {
            return Err(format!("entry {i} differs after the call"));
        }
    }
    Ok(f[11])
}

fn data() -> impl Iterator<Item = &'static str> {
    VECTORS.lines().filter(|l| !l.starts_with('#')).skip(1)
}

#[test]
fn next_time_and_advance_match_machine_replay() {
    let mut routes = std::collections::BTreeMap::new();
    for (n, line) in data().enumerate() {
        let route = check(n, line).unwrap_or_else(|e| panic!("vector {n}: {e}\n{line}"));
        *routes.entry(route).or_insert(0) += 1;
    }
    // 3,072 seeded cases, then 846 targeted ones: the year-range end and
    // leap-second contexts below the first candidate (review finding a202).
    assert_eq!(routes.values().sum::<usize>(), 3918);
    assert_eq!(routes.len(), 3, "{routes:?}");
}

#[test]
fn corrupted_times_are_rejected() {
    // Flipping one bit of the native time or count must fail every hit route.
    let mut rejected = 0;
    let mut hits = 0;
    for (n, line) in data().enumerate() {
        let mut f: Vec<String> = line.split('\t').map(str::to_string).collect();
        if f[11] == "missing" {
            continue;
        }
        hits += 1;
        let column = if n % 2 == 0 { 12 } else { 13 };
        let mut raw = f[column].clone().into_bytes();
        raw[1] = if raw[1] == b'0' { b'1' } else { b'0' };
        f[column] = String::from_utf8(raw).unwrap();
        rejected += usize::from(check(n, &f.join("\t")).is_err());
    }
    assert_eq!(rejected, hits);
}
