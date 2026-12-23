//! Node #115 begin_block 0x54a9c70, distribute_funding row loop, against
//! `Exchange::begin_block_with_funding`. Vectors come from
//! research/work-items/RE-008-node115-begin-block-distribute-funding/distribute.py:
//! one dex, one funding row, the target run from its entry to the
//! settlement 0x44770f0. Each line holds the inputs, then every
//! (key, rate bits) passed to the rate map insert 0x4dcf640 and the
//! missing-key vector at the end of the row loop (0x54aa129).

use exchange::{
    assets::Pdi as Group,
    begin_block::{Bucket, FundingRow},
    dex_registry::{registry::Pdi, schema::DexMetadata},
    funding_rate::Config,
    orchestrator::{Exchange, PerpDexClearinghouse},
};
use std::collections::{BTreeMap, BTreeSet};

const VECTORS: &str = include_str!("data/distribute_funding_115.tsv");
/// The same cases run on to the end of the phase 0x54aa9df with the
/// settlement 0x44770f0 and 0x51fc8f0 cut at their entries: the inputs,
/// `=>`, the calls in order, each sample entry as key:capacity:length
/// after the phase, and the byte-lock sites passed.
const THROUGH: &str = include_str!("data/distribute_funding_through_115.tsv");

fn hex(s: &str) -> u64 {
    u64::from_str_radix(s, 16).unwrap()
}

fn pairs(s: &str) -> Vec<(u64, u64)> {
    if s == "-" {
        return vec![];
    }
    s.split(',')
        .map(|p| {
            let (k, v) = p.split_once(':').unwrap();
            (k.parse().unwrap(), hex(v))
        })
        .collect()
}

fn map(s: &str) -> BTreeMap<u64, f64> {
    pairs(s).into_iter().map(|(k, v)| (k, f64::from_bits(v))).collect()
}

fn keys(s: &str) -> Vec<u64> {
    if s == "-" {
        return vec![];
    }
    s.split(',').map(|k| k.parse().unwrap()).collect()
}

struct Case {
    dex: u64,
    count: u64,
    samples: BTreeMap<u64, Vec<f64>>,
    interest: BTreeMap<u64, f64>,
    clamp: BTreeMap<u64, f64>,
    mult: BTreeMap<u64, f64>,
    default: f64,
    excluded: BTreeSet<u64>,
    rates: Vec<(u64, u64)>,
    missing: Vec<u64>,
}

fn parse(line: &str) -> Case {
    let f: Vec<&str> = line.split(' ').collect();
    assert_eq!((f.len(), f[8]), (11, "=>"), "{line}");
    let mut samples = BTreeMap::new();
    if f[2] != "-" {
        for item in f[2].split(';') {
            let (k, v) = item.split_once(':').unwrap();
            let vals = if v.is_empty() {
                vec![]
            } else {
                v.split(',').map(|b| f64::from_bits(hex(b))).collect()
            };
            samples.insert(k.parse().unwrap(), vals);
        }
    }
    Case {
        dex: f[0].parse().unwrap(),
        count: f[1].parse().unwrap(),
        samples,
        interest: map(f[3]),
        clamp: map(f[4]),
        mult: map(f[5]),
        default: f64::from_bits(hex(f[6])),
        excluded: keys(f[7]).into_iter().collect(),
        rates: pairs(f[9]),
        missing: keys(f[10]),
    }
}

fn run(case: &Case) -> (Vec<(u64, u64)>, Vec<u64>) {
    let mut ex = Exchange::new();
    let main = DexMetadata::Main {
        asset_to_recent_oi: vec![],
        override_max_oi_per_second: vec![],
        reset_recent_oi_bucket_guard: Default::default(),
        assets_at_open_interest_cap: Default::default(),
    };
    let ch = PerpDexClearinghouse {
        funding_samples: case.samples.clone(),
        ..Default::default()
    };
    ex.dex_registry.register_main(main, ch).unwrap();
    // The target run uses period 1000 with the last bucket 0 and 43200 s.
    let mut bucket = Bucket {
        interval_ms: 1000.try_into().unwrap(),
        last_bucket: 0,
    };
    let rows = [FundingRow {
        group: Group(case.dex),
        item_count: case.count,
        exclusions: &case.excluded,
        config: Config {
            baselines: &case.interest,
            correction_bounds: &case.clamp,
            default_correction_bound: case.default,
            multipliers: &case.mult,
        },
    }];
    let mut seen = vec![];
    let batch = ex
        .begin_block_with_funding(1, 43_200_000, &mut bucket, &rows, |pdi, _, rates| {
            assert_eq!(pdi, Pdi(0));
            seen = rates.iter().map(|(k, v)| (*k, v.to_bits())).collect();
            Ok::<_, ()>(())
        })
        .unwrap()
        .unwrap();
    assert_eq!(
        batch.rates.iter().map(|(k, v)| (*k, v.to_bits())).collect::<Vec<_>>(),
        seen
    );
    (seen, batch.missing_keys)
}

#[test]
fn distribute_funding_rows_match_the_target_vectors() {
    let mut count = 0;
    let mut missing = 0;
    for line in VECTORS.lines() {
        let case = parse(line);
        let (rates, keys) = run(&case);
        assert_eq!(rates, case.rates, "rates {line}");
        assert_eq!(keys, case.missing, "missing keys {line}");
        missing += keys.len();
        count += 1;
    }
    assert_eq!((count, missing), (49, 31));
}

#[test]
fn edited_distribute_vectors_are_detected() {
    let line = VECTORS.lines().nth(3).unwrap();
    let mut case = parse(line);
    assert_eq!(run(&case), (case.rates.clone(), case.missing.clone()));
    // Dropping the exclusion of key 2 adds it to the missing list.
    case.excluded.clear();
    assert_ne!(run(&case).1, case.missing);
    let mut case = parse(VECTORS.lines().next().unwrap());
    case.rates[0].1 ^= 1;
    assert_ne!(run(&case).0, case.rates);
}

/// Settlement calls and the sample vectors after the phase.
fn run_through(case: &Case) -> (usize, BTreeMap<u64, usize>) {
    let mut ex = Exchange::new();
    let main = DexMetadata::Main {
        asset_to_recent_oi: vec![],
        override_max_oi_per_second: vec![],
        reset_recent_oi_bucket_guard: Default::default(),
        assets_at_open_interest_cap: Default::default(),
    };
    let ch = PerpDexClearinghouse {
        funding_samples: case.samples.clone(),
        ..Default::default()
    };
    ex.dex_registry.register_main(main, ch).unwrap();
    let mut bucket = Bucket {
        interval_ms: 1000.try_into().unwrap(),
        last_bucket: 0,
    };
    let rows = [FundingRow {
        group: Group(case.dex),
        item_count: case.count,
        exclusions: &case.excluded,
        config: Config {
            baselines: &case.interest,
            correction_bounds: &case.clamp,
            default_correction_bound: case.default,
            multipliers: &case.mult,
        },
    }];
    let mut calls = 0;
    ex.begin_block_with_funding(1, 43_200_000, &mut bucket, &rows, |_, _, _| {
        calls += 1;
        Ok::<_, ()>(())
    })
    .unwrap()
    .unwrap();
    let ch = &ex.dex_registry.get(Pdi(0)).unwrap().clearinghouse;
    let lengths = ch.funding_samples.iter().map(|(k, v)| (*k, v.len())).collect();
    (calls, lengths)
}

/// Through lines whose settlement count or sample vectors differ from Rust.
fn through_failures(text: &str) -> (usize, Vec<String>) {
    let mut cases = 0;
    let mut failed = vec![];
    for line in text.lines() {
        let f: Vec<&str> = line.split(' ').collect();
        assert_eq!((f.len(), f[8]), (12, "=>"), "{line}");
        let case = parse(&format!("{} => - -", f[..8].join(" ")));
        // One dex row: the target settles it once (dex row +0x0), then
        // calls 0x51fc8f0 once.
        let settles = f[9].split(';').filter(|c| c.starts_with("settle:")).count();
        let mut target = BTreeMap::new();
        if f[10] != "-" {
            for e in f[10].split(',') {
                let p: Vec<&str> = e.split(':').collect();
                let key: u64 = p[0].parse().unwrap();
                // The capacity is the one the world built (input length, at least 1).
                let cap: usize = p[1].parse().unwrap();
                assert_eq!(cap, case.samples[&key].len().max(1), "capacity {line}");
                target.insert(key, p[2].parse::<usize>().unwrap());
            }
        }
        if run_through(&case) != (settles, target) {
            failed.push(line.to_owned());
        }
        cases += 1;
    }
    (cases, failed)
}

#[test]
fn distribute_funding_phase_end_matches_the_target() {
    let (cases, failed) = through_failures(THROUGH);
    assert_eq!(cases, 49);
    assert!(failed.is_empty(), "{failed:#?}");
    // Every case with samples had nonzero input lengths somewhere.
    assert!(THROUGH.lines().filter(|l| l.split(' ').nth(10) != Some("-")).count() > 40);
}

#[test]
fn edited_through_vectors_are_detected() {
    // A sample length left at 1, and a second settlement call.
    let row = THROUGH.lines().position(|l| l.split(' ').nth(10) != Some("-")).unwrap();
    for (from, to) in [(":0 0x54aa", ":1 0x54aa"), (";after:", ";settle:+0x0:0;after:")] {
        let edited: Vec<String> = THROUGH
            .lines()
            .enumerate()
            .map(|(i, l)| if i == row { l.replacen(from, to, 1) } else { l.to_owned() })
            .collect();
        let (_, failed) = through_failures(&(edited.join("\n") + "\n"));
        assert_eq!(failed.len(), 1, "{from}");
    }
}
