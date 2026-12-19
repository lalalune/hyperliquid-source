//! Replays the node #115 `0x44896f0` window cases interpreted by
//! `research/work-items/RE-004-i3913-volume-writer-window-shapes/verify.py`.

use std::collections::{BTreeMap, VecDeque};

use node115_fees::daily_credit::{day_entry, day_entry_with_limits};
use node115_fees::daily_lanes::{DailyVolumes, Lanes};

const CASES: &str =
    include_str!("../../../research/work-items/RE-004-i3913-volume-writer-window-shapes/cases.tsv");
const DATE: i32 = 20_000;

type Row = (i32, u64, u64);

struct Window {
    label: String,
    user: bool,
    before: (String, Vec<Row>),
    after: (String, Vec<Row>),
    read: Vec<u64>,
}

fn rows(text: &str) -> Vec<Row> {
    if text == "-" {
        return Vec::new();
    }
    text.split(',')
        .map(|r| {
            let p: Vec<&str> = r.split(':').collect();
            (
                p[0].parse().unwrap(),
                p[1].parse().unwrap(),
                p[2].parse().unwrap(),
            )
        })
        .collect()
}

fn parse() -> ((u64, u64), Vec<Window>) {
    let mut amounts = None;
    let mut out = Vec::new();
    for line in CASES.lines().filter(|l| !l.starts_with('#')) {
        let f: Vec<&str> = line.split('\t').collect();
        if f[0] == "amounts" {
            amounts = Some((f[1].parse().unwrap(), f[2].parse().unwrap()));
            continue;
        }
        out.push(Window {
            label: f[0].to_string(),
            user: f[1] == "user",
            before: (f[2].to_string(), rows(f[3])),
            after: (f[4].to_string(), rows(f[5])),
            read: f[7..]
                .iter()
                .filter(|v| !v.is_empty())
                .map(|v| v.parse().unwrap())
                .collect(),
        });
    }
    (amounts.unwrap(), out)
}

fn build(kind: &str, rows: &[Row]) -> DailyVolumes<i32> {
    let it = rows.iter().map(|&(d, a, b)| (d, (a, b)));
    match kind {
        "deque" => DailyVolumes::Ring(it.collect::<VecDeque<_>>()),
        "tree" => DailyVolumes::Tree(it.collect::<BTreeMap<_, _>>()),
        _ => panic!("{kind}"),
    }
}

fn flatten(rows: &DailyVolumes<i32>) -> (&'static str, Vec<Row>) {
    match rows {
        DailyVolumes::Ring(r) => ("deque", r.iter().map(|&(d, (a, b))| (d, a, b)).collect()),
        DailyVolumes::Tree(t) => ("tree", t.iter().map(|(&d, &(a, b))| (d, a, b)).collect()),
    }
}

fn credit(
    rows: &mut DailyVolumes<i32>,
    delta: Lanes,
    entry: impl Fn(&mut DailyVolumes<i32>, i32) -> &mut Lanes,
) {
    let lanes = entry(rows, DATE);
    lanes.0 += delta.0;
    lanes.1 += delta.1;
}

fn delta(window: &Window, (a, b): (u64, u64)) -> Lanes {
    // Side 1, marker 1: the user's lane 1 gets A; the aggregate gets (A, B).
    if window.user { (0, a) } else { (a, b) }
}

#[test]
fn window_cases_match_interpreted_0x44896f0() {
    let (amounts, windows) = parse();
    assert_eq!(windows.len(), 32);
    for w in &windows {
        // Side 1 writes both windows of every case.
        let mut rows = build(&w.before.0, &w.before.1);
        credit(&mut rows, delta(w, amounts), day_entry);
        let (kind, got) = flatten(&rows);
        assert_eq!(
            (kind, &got),
            (w.after.0.as_str(), &w.after.1),
            "{} {}",
            w.label,
            w.user
        );
        // The 14-day readers 0x3674670 and 0x5b015a0 on the written window.
        let sum = rows.previous_days(14, |n| DATE + 1 - n as i32, u64::saturating_add);
        let want = if w.user {
            vec![sum.0, sum.1]
        } else {
            vec![sum.0]
        };
        assert_eq!(w.read, want, "{} readers", w.label);
    }
}

#[test]
fn every_representation_pair_is_covered() {
    let (_, windows) = parse();
    let pairs: std::collections::BTreeSet<(String, String)> = windows
        .iter()
        .map(|w| (w.before.0.clone(), w.after.0.clone()))
        .collect();
    for pair in [
        ("deque", "deque"),
        ("deque", "tree"),
        ("tree", "tree"),
        ("tree", "deque"),
    ] {
        assert!(pairs.contains(&(pair.0.into(), pair.1.into())), "{pair:?}");
    }
}

#[test]
fn limit_mutants_are_refuted_by_the_vectors() {
    let (amounts, windows) = parse();
    for (below, at) in [
        (31, 64),
        (33, 64),
        (32, 63),
        (32, 65),
        (0, 64),
        (32, usize::MAX),
    ] {
        let refuted = windows.iter().any(|w| {
            let mut rows = build(&w.before.0, &w.before.1);
            credit(&mut rows, delta(w, amounts), |r, k| {
                day_entry_with_limits(r, k, below, at)
            });
            let (kind, got) = flatten(&rows);
            (kind, got) != (w.after.0.as_str(), w.after.1.clone())
        });
        assert!(refuted, "limits ({below}, {at}) survive");
    }
}
