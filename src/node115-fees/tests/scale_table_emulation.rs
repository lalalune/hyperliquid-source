//! Replays the node #115 `0x44896f0` scale table cases interpreted by
//! `research/work-items/RE-004-i3913-volume-writer-scale-table/verify.py`.

use node115_fees::credit::{
    FillScaleSource, compute_fill_fee_triple, compute_fill_fee_triple_from, fill_scales,
};

const VECTORS: &str =
    include_str!("../../../research/work-items/RE-004-i3913-volume-writer-scale-table/vectors.tsv");
const NOTIONAL: u64 = 123_456_789_000;
const RATE: f64 = 0.75;
const ASSET: u64 = 7;

struct Case {
    label: String,
    entries: Vec<(u64, f64, u8)>,
    target: (u64, u64, u64),
}

fn cases() -> Vec<Case> {
    let mut out = Vec::new();
    for line in VECTORS.lines().filter(|l| !l.starts_with('#')) {
        let f: Vec<&str> = line.split('\t').collect();
        assert_eq!(f.len(), 5, "{line}");
        let entries = if f[1] == "-" {
            Vec::new()
        } else {
            f[1].split(';')
                .map(|e| {
                    let p: Vec<&str> = e.split(':').collect();
                    (
                        p[0].parse().unwrap(),
                        p[1].parse().unwrap(),
                        p[2].parse().unwrap(),
                    )
                })
                .collect()
        };
        let n = |i: usize| f[i].parse::<u64>().unwrap();
        out.push(Case {
            label: f[0].to_string(),
            entries,
            target: (n(2), n(3), n(4)),
        });
    }
    out
}

/// The writer looks the fill asset up in the table; the first match is the entry.
fn source(entries: &[(u64, f64, u8)]) -> FillScaleSource {
    FillScaleSource::Hip3Table(
        entries
            .iter()
            .find(|e| e.0 == ASSET)
            .map(|&(_, scale, tag)| (scale, tag)),
    )
}

#[test]
fn scale_table_cases_match_interpreted_0x44896f0() {
    let cases = cases();
    assert_eq!(cases.len(), 15);
    for case in &cases {
        let got = compute_fill_fee_triple_from(NOTIONAL, RATE, source(&case.entries));
        assert_eq!(got, case.target, "{}", case.label);
    }
}

#[test]
fn every_tag_arm_is_covered_and_distinguished() {
    let cases = cases();
    let tags: std::collections::BTreeSet<u8> = cases
        .iter()
        .filter_map(|c| c.entries.iter().find(|e| e.0 == ASSET).map(|e| e.2))
        .collect();
    assert_eq!(tags.into_iter().collect::<Vec<_>>(), [0, 1, 2, 3]);
    assert!(cases.iter().any(|c| c.entries.is_empty()));
    assert!(
        cases
            .iter()
            .any(|c| !c.entries.is_empty() && c.entries.iter().all(|e| e.0 != ASSET))
    );
}

#[test]
fn legacy_growth_arguments_are_a_nonzero_tag_entry() {
    // The earlier signature covers absent entries and tags 1 and 2 only.
    for case in cases() {
        match case.entries.iter().find(|e| e.0 == ASSET) {
            None => assert_eq!(
                compute_fill_fee_triple(NOTIONAL, RATE, true, true, None),
                case.target,
                "{}",
                case.label
            ),
            Some(&(_, scale, 1 | 2)) => assert_eq!(
                compute_fill_fee_triple(NOTIONAL, RATE, true, true, Some(scale)),
                case.target,
                "{}",
                case.label
            ),
            Some(_) => {}
        }
    }
    // The fixed HIP-3 arm is the 5.0 tag 0 entry and agrees with the lane packet's value.
    assert_eq!(
        fill_scales(FillScaleSource::Hip3Fixed),
        fill_scales(FillScaleSource::Hip3Table(Some((5.0, 0))))
    );
    assert_eq!(
        compute_fill_fee_triple(NOTIONAL, RATE, true, false, None),
        (925_925, 9_259_259, 925_925)
    );
}

/// Mutants of the scale rule, each refuted by some interpreted case.
#[test]
fn rule_mutants_are_refuted_by_the_vectors() {
    type Rule = fn(Option<(f64, u8)>) -> (f64, f64);
    let mutants: [(&str, Rule); 4] = [
        ("tag 3 like other tags", |e| match e {
            Some((s, _)) => (1.0, s.min(1.0)),
            None => (1.0, 1.0),
        }),
        ("no 0.1 factor for tag 0", |e| match e {
            Some((_, 3)) => (1.0, 0.0),
            Some((s, _)) => (1.0, s.min(1.0)),
            None => (1.0, 1.0),
        }),
        ("absent entry gives third scale 0", |e| match e {
            None => (1.0, 0.0),
            Some(x) => fill_scales(FillScaleSource::Hip3Table(Some(x))),
        }),
        ("no cap at 1.0", |e| match e {
            Some((_, 3)) => (1.0, 0.0),
            Some((s, 0)) => (0.1, s * 0.1),
            Some((s, _)) => (1.0, s),
            None => (1.0, 1.0),
        }),
    ];
    let cases = cases();
    for (name, rule) in mutants {
        let refuted = cases.iter().any(|c| {
            let entry = c.entries.iter().find(|e| e.0 == ASSET).map(|e| (e.1, e.2));
            let (a, s) = rule(entry);
            let triple = (
                node115_fees::scale_fill_fee_component(NOTIONAL, a, RATE),
                c.target.1,
                node115_fees::scale_fill_fee_component(NOTIONAL, s, RATE),
            );
            triple != c.target
        });
        assert!(refuted, "mutant survives: {name}");
    }
}
