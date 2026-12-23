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
