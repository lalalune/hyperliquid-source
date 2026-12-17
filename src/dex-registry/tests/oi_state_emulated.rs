//! RE-007-node115-oi-state-emulation: the dex-registry encoders against the
//! bytes that the node #115 writers produced in the offline interpreter
//! (`research/work-items/RE-007-node115-oi-state-emulation/oracle.tsv`, re-derived
//! from the pinned ELF by that packet's `verify.py`).

use std::collections::{BTreeMap, BTreeSet};
use std::str::FromStr;

use dex_registry::msgpack;
use dex_registry::schema::{DexMetadata, Hip3Schema, RecentOiBucketGuard, WireMode};
use dex_registry::sub_deployers::SubDeployers;

const ORACLE: &str =
    include_str!("../../../research/work-items/RE-007-node115-oi-state-emulation/oracle.tsv");

fn rows(kind: &str) -> Vec<Vec<&'static str>> {
    ORACLE
        .lines()
        .map(|line| line.split('\t').collect::<Vec<_>>())
        .filter(|f| f[0] == kind)
        .collect()
}

fn unhex(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
        .collect()
}

fn pairs<V: FromStr>(text: &str) -> Vec<(u64, V)>
where
    V::Err: std::fmt::Debug,
{
    if text == "-" {
        return Vec::new();
    }
    text.split(';')
        .map(|p| {
            let (k, v) = p.split_once(':').unwrap();
            (k.parse().unwrap(), v.parse().unwrap())
        })
        .collect()
}

fn mode(text: &str) -> WireMode {
    match text {
        "array" => WireMode::Array,
        "map" => WireMode::Map,
        other => panic!("wire mode {other}"),
    }
}

#[test]
fn primitive_writers_match_node115() {
    let mut count = 0;
    for kind in ["uint", "sint", "array", "str"] {
        for f in rows(kind) {
            let mut out = Vec::new();
            match kind {
                "uint" => msgpack::write_u64(&mut out, f[2].parse().unwrap()),
                "sint" => msgpack::write_i64(&mut out, f[2].parse().unwrap()),
                "array" => msgpack::write_array_len(&mut out, f[2].parse().unwrap()),
                _ => {
                    let n: usize = f[2].parse().unwrap();
                    let text: Vec<u8> = (0..n).map(|i| b'a' + (i % 26) as u8).collect();
                    msgpack::write_str(&mut out, &text);
                }
            }
            assert_eq!(out, unhex(f[3]), "{}", f[1]);
            count += 1;
        }
    }
    assert_eq!(count, 46);
}

/// `0x2bc2700` (Main arm) on ring-buffer and B-tree containers, both wire
/// modes and writer byte `+0x1c` = 0, 1, 2. The pair entries are listed in the
/// order the native container yields them.
#[test]
fn main_envelope_matches_node115_arm() {
    let main = rows("main");
    assert_eq!(main.len(), 24);
    for f in main {
        let (last, millis) = f[7].split_once(':').unwrap();
        let keys: Vec<u64> = match f[8] {
            "-" => Vec::new(),
            list => list.split(';').map(|k| k.parse().unwrap()).collect(),
        };
        let set: BTreeSet<u64> = keys.iter().copied().collect();
        assert!(set.iter().eq(keys.iter()), "{}: set order", f[1]);
        let value = DexMetadata::Main {
            asset_to_recent_oi: pairs::<i64>(f[5]),
            override_max_oi_per_second: pairs::<u64>(f[6]),
            reset_recent_oi_bucket_guard: RecentOiBucketGuard {
                last_bucket: last.parse().unwrap(),
                bucket_millis: millis.parse().unwrap(),
            },
            assets_at_open_interest_cap: set,
        };
        let mut out = Vec::new();
        value.encode_msgpack(mode(f[2]), &mut out);
        assert_eq!(out, unhex(f[9]), "{} {} +0x1c={}", f[1], f[2], f[3]);
    }
}

fn schema(caps: BTreeMap<u64, u64>) -> Hip3Schema {
    Hip3Schema {
        name: "n".into(),
        full_name: "f".into(),
        deployer: [0x11; 20],
        oracle_updater: None,
        fee_recipient: None,
        asset_to_oi_cap: caps,
        sub_deployers: SubDeployers::default(),
    }
}

/// Positions where `full` is `empty` with the #115 empty field replaced by the
/// #115 field bytes.
fn splices(empty: &[u8], full: &[u8], field0: &[u8], field: &[u8]) -> usize {
    (0..=empty.len() - field0.len())
        .filter(|&p| {
            empty[p..p + field0.len()] == *field0
                && full.len() + field0.len() == empty.len() + field.len()
                && full[..p] == empty[..p]
                && full[p..p + field.len()] == *field
                && full[p + field.len()..] == empty[p + field0.len()..]
        })
        .count()
}

/// `0x2ce96a0` (the Hip3 `asset_to_oi_cap` field helper, key included in map
/// mode). `Hip3Schema::encode_msgpack` must place exactly the #115 field bytes
/// between its unchanged neighbours. Keys reach 2^64 - 1: the native key is a
/// qword in both container forms. Ring containers whose order is not ascending
/// stay outside the `BTreeMap` model.
#[test]
fn hip3_asset_to_oi_cap_matches_node115_field_helper() {
    let oi = rows("oicap");
    assert_eq!(oi.len(), 36);
    let (mut matched, mut unordered) = (0, 0);
    for f in &oi {
        let wire = mode(f[2]);
        let field0 = oi
            .iter()
            .find(|g| g[1] == "oi-ring-empty" && g[2] == f[2] && g[3] == f[3])
            .map(|g| unhex(g[7]))
            .unwrap();
        let entries = pairs::<u64>(f[5]);
        let caps: BTreeMap<u64, u64> = entries.iter().copied().collect();
        assert_eq!(caps.len(), entries.len(), "{}: duplicate key", f[1]);
        let (mut empty, mut full) = (Vec::new(), Vec::new());
        schema(BTreeMap::new()).encode_msgpack(wire, &mut empty);
        schema(caps).encode_msgpack(wire, &mut full);
        if entries.is_empty() {
            assert_eq!((&full, &unhex(f[7])), (&empty, &field0), "{}", f[1]);
            matched += 1;
            continue;
        }
        let found = splices(&empty, &full, &field0, &unhex(f[7]));
        match f[6] {
            "ascending" => {
                assert_eq!(found, 1, "{} {} +0x1c={}", f[1], f[2], f[3]);
                matched += 1;
            }
            "unordered" => {
                assert_eq!(found, 0, "{}: ring order is not a BTreeMap order", f[1]);
                unordered += 1;
            }
            other => panic!("order {other}"),
        }
    }
    assert_eq!((matched, unordered), (30, 6));
}
