//! RE-010 #3924. Stake test 0x430a340 (slot 0x64e8ce8) of the l1 vote tracker against the interpreted node #115
//! function.
//!
//! Reads `research/work-items/RE-010-node115-vote-quorum-weight/cases.tsv`. Each row was derived by interpreting
//! 0x430a340 of node #115 (`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`) in
//! `tools/x86_115.py` with its voter fold 0x4351890, iterators and lookups interpreted, over compact and B-tree
//! weight maps and two voter-set shapes. `l1_vote::quorum_reached` must give the same bool on every row.
use action_dispatch::{action_wire::Address, l1_vote::quorum_reached};
use std::collections::{BTreeMap, BTreeSet};

const CASES: &str =
    include_str!("../../../research/work-items/RE-010-node115-vote-quorum-weight/cases.tsv");

/// verify.py's members: a<i> is 0x10 * (i + 1) followed by 1..=19; x is 0x05 followed by 1..=19.
fn member(name: &str) -> Address {
    let first = match name {
        "x" => 0x05,
        a => 0x10 * (a.strip_prefix('a').unwrap().parse::<u8>().unwrap() + 1),
    };
    std::array::from_fn(|i| if i == 0 { first } else { i as u8 })
}

fn fraction(text: &str) -> f64 {
    match text {
        "2/3" => 2.0 / 3.0,
        "nan" => f64::NAN,
        t => t.parse().unwrap(),
    }
}

struct Row {
    name: String,
    weights: BTreeMap<Address, u64>,
    fraction: f64,
    voters: BTreeSet<Address>,
    expected: bool,
}

fn rows() -> Vec<Row> {
    let mut lines = CASES.lines();
    assert_eq!(
        lines.next(),
        Some("scenario\tmap\tset\tweights\tfraction\tvoters\tresult")
    );
    lines
        .map(|line| {
            let f: Vec<&str> = line.split('\t').collect();
            assert_eq!(f.len(), 7, "{line}");
            let weights = if f[3] == "none" {
                BTreeMap::new()
            } else {
                f[3].split(',')
                    .map(|kv| {
                        let (k, v) = kv.split_once('=').unwrap();
                        (member(k), v.parse().unwrap())
                    })
                    .collect()
            };
            let voters = if f[5] == "none" {
                BTreeSet::new()
            } else {
                f[5].split(',').map(member).collect()
            };
            Row {
                name: format!("{}/{}/{}", f[0], f[1], f[2]),
                weights,
                fraction: fraction(f[4]),
                voters,
                expected: match f[6] {
                    "true" => true,
                    "false" => false,
                    other => panic!("result {other}"),
                },
            }
        })
        .collect()
}

fn disagreements(m: impl Fn(&BTreeMap<Address, u64>, f64, &BTreeSet<Address>) -> bool) -> Vec<String> {
    rows()
        .into_iter()
        .filter(|r| m(&r.weights, r.fraction, &r.voters) != r.expected)
        .map(|r| r.name)
        .collect()
}

#[test]
fn quorum_reached_matches_interpreted_node() {
    let rows = rows();
    assert_eq!(rows.len(), 136);
    assert_eq!(rows.iter().filter(|r| r.expected).count(), 48);
    assert_eq!(disagreements(quorum_reached), Vec::<String>::new());
}

fn sums(w: &BTreeMap<Address, u64>, v: &BTreeSet<Address>) -> (Option<u64>, Option<u64>) {
    (
        v.iter().filter_map(|x| w.get(x)).try_fold(0u64, |s, x| s.checked_add(*x)),
        w.values().try_fold(0u64, |s, x| s.checked_add(*x)),
    )
}

#[test]
fn model_controls_are_detected() {
    // At or above the threshold instead of strictly above.
    let at_least = |w: &BTreeMap<Address, u64>, f: f64, v: &BTreeSet<Address>| match sums(w, v) {
        (Some(a), Some(t)) => a as f64 >= t as f64 * f,
        _ => false,
    };
    // Exact integer comparison voted * 3 > total * 2 for every fraction (the u64 policy of 0x422e280).
    let integer_two_thirds = |w: &BTreeMap<Address, u64>, _: f64, v: &BTreeSet<Address>| match sums(w, v) {
        (Some(a), Some(t)) => a as u128 * 3 > t as u128 * 2,
        _ => false,
    };
    // Wrapping sums.
    let wrapping = |w: &BTreeMap<Address, u64>, f: f64, v: &BTreeSet<Address>| {
        let a = v.iter().filter_map(|x| w.get(x)).fold(0u64, |s, x| s.wrapping_add(*x));
        let t = w.values().fold(0u64, |s, x| s.wrapping_add(*x));
        a as f64 > t as f64 * f
    };
    // Voters absent from the weights count one each.
    let absent_counts = |w: &BTreeMap<Address, u64>, f: f64, v: &BTreeSet<Address>| match sums(w, v) {
        (Some(a), Some(t)) => (a + v.iter().filter(|x| !w.contains_key(*x)).count() as u64) as f64 > t as f64 * f,
        _ => false,
    };
    // Share of voters by count rather than stake.
    let by_count = |w: &BTreeMap<Address, u64>, f: f64, v: &BTreeSet<Address>| {
        v.iter().filter(|x| w.contains_key(*x)).count() as f64 > w.len() as f64 * f
    };
    assert!(!disagreements(at_least).is_empty(), "at_least");
    assert!(!disagreements(integer_two_thirds).is_empty(), "integer_two_thirds");
    assert!(!disagreements(wrapping).is_empty(), "wrapping");
    assert!(!disagreements(absent_counts).is_empty(), "absent_counts");
    assert!(!disagreements(by_count).is_empty(), "by_count");
}
