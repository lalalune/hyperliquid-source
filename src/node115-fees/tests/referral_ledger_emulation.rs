//! Replays the node #115 `0x3c1a3f0` / `0x3c1a250` ledger cases interpreted by
//! `research/work-items/RE-004-i3913-referral-ledger-writers/verify.py`, then the referral
//! selector `0x3c17390` on the ledger they leave.

use std::collections::{BTreeMap, HashMap, VecDeque};

use node115_assets::qtys::{OverflowKind, OverflowSink};
use node115_fees::credit::FeeLedger;
use node115_fees::referral_volume::{ReferralTracker, ReferralUser, TokenVolume, TokenVolumes};
use node115_fees::token_ledger::{credit_cumulative, token_entry_with_limits, touch_for_credit};

const CASES: &str =
    include_str!("../../../research/work-items/RE-004-i3913-referral-ledger-writers/cases.tsv");
const USER: [u8; 20] = [
    1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20,
];
const RATE: f64 = 0.25;

type Row = (u64, u64, u64);

struct Case {
    label: String,
    ops: Vec<(char, u64, u64)>,
    before: (String, Vec<Row>),
    after: (String, Vec<Row>),
    second: Vec<(u64, u64)>,
    op_reports: Vec<usize>,
    discount: f64,
}

#[derive(Default)]
struct Count(usize);

impl OverflowSink for Count {
    fn report(&mut self, kind: OverflowKind) {
        assert_eq!(kind, OverflowKind::UnsignedAdd);
        self.0 += 1;
    }
}

fn triples(text: &str) -> Vec<Row> {
    if text == "-" {
        return Vec::new();
    }
    text.split(',')
        .map(|r| {
            let p: Vec<u64> = r.split(':').map(|v| v.parse().unwrap()).collect();
            (p[0], p[1], p[2])
        })
        .collect()
}

fn parse() -> Vec<Case> {
    let mut out = Vec::new();
    for line in CASES.lines().filter(|l| !l.starts_with('#')) {
        let f: Vec<&str> = line.split('\t').collect();
        assert_eq!(f.len(), 11, "{line}");
        let ops = f[1]
            .split(',')
            .map(|o| {
                let p: Vec<&str> = o.split(':').collect();
                (
                    p[0].chars().next().unwrap(),
                    p[1].parse().unwrap(),
                    p[2].parse().unwrap(),
                )
            })
            .collect();
        let second = if f[7] == "-" {
            Vec::new()
        } else {
            f[7].split(',')
                .map(|kv| {
                    let (k, v) = kv.split_once(':').unwrap();
                    (k.parse().unwrap(), v.parse().unwrap())
                })
                .collect()
        };
        out.push(Case {
            label: f[0].to_string(),
            ops,
            before: (f[2].to_string(), triples(f[3])),
            after: (f[4].to_string(), triples(f[5])),
            second,
            op_reports: f[8]
                .split('/')
                .map(|r| if r == "-" { 0 } else { r.split(',').count() })
                .collect(),
            discount: f[9].parse().unwrap(),
        })
    }
    out
}

fn volumes(kind: &str, rows: &[Row]) -> TokenVolumes {
    match kind {
        "deque" => TokenVolumes::Deque(
            rows.iter()
                .map(|r| (r.0, TokenVolume::new(r.1)))
                .collect::<VecDeque<_>>(),
        ),
        "tree" => TokenVolumes::Tree(
            rows.iter()
                .map(|r| (r.0, TokenVolume::new(r.1)))
                .collect::<BTreeMap<_, _>>(),
        ),
        other => panic!("kind {other}"),
    }
}

fn shape(v: &TokenVolumes) -> (&'static str, Vec<(u64, u64)>) {
    match v {
        TokenVolumes::Deque(d) => ("deque", d.iter().map(|r| (r.0, r.1.cumulative)).collect()),
        TokenVolumes::Tree(t) => ("tree", t.iter().map(|(k, v)| (*k, v.cumulative)).collect()),
    }
}

/// Runs one case (with other representation limits when given); returns the mismatches.
fn replay(case: &Case, limits: Option<(usize, usize)>) -> Vec<String> {
    let mut bad = Vec::new();
    let mut ledger = volumes(&case.before.0, &case.before.1);
    let mut cells = FeeLedger::default();
    for r in &case.before.1 {
        let cell = cells.primary_cells.entry((USER, r.0)).or_default();
        cell.extra_credit = r.1;
        cell.credit = r.2;
    }
    for (i, &(op, key, amount)) in case.ops.iter().enumerate() {
        let (mut a, mut b) = (Count::default(), Count::default());
        match op {
            'x' => {
                match limits {
                    None => credit_cumulative(&mut ledger, key, amount, &mut a),
                    Some((below, at)) => {
                        let cell = token_entry_with_limits(&mut ledger, key, below, at);
                        cell.cumulative = cell.cumulative.saturating_add(amount);
                    }
                }
                cells.extra_credit(USER, key, amount, &mut b);
            }
            'c' => {
                match limits {
                    None => touch_for_credit(&mut ledger, key, amount),
                    Some((below, at)) => {
                        if amount != 0 {
                            token_entry_with_limits(&mut ledger, key, below, at);
                        }
                    }
                }
                cells.credit(USER, key, amount, &mut b);
            }
            other => panic!("op {other}"),
        }
        if op == 'x' && limits.is_none() && a.0 != b.0 {
            bad.push(format!(
                "{}: op {i} reports differ between models",
                case.label
            ));
        }
        if b.0 != case.op_reports[i] {
            bad.push(format!(
                "{}: op {i} reports {} vs {}",
                case.label, b.0, case.op_reports[i]
            ));
        }
    }
    let (kind, rows) = shape(&ledger);
    let want: Vec<(u64, u64)> = case.after.1.iter().map(|r| (r.0, r.1)).collect();
    if kind != case.after.0 {
        bad.push(format!("{}: kind {kind} vs {}", case.label, case.after.0));
    }
    if rows != want {
        bad.push(format!("{}: word 0 rows differ", case.label));
    }
    let cell_rows: Vec<Row> = cells
        .primary_cells
        .iter()
        .map(|((_, k), c)| (*k, c.extra_credit, c.credit))
        .collect();
    if cell_rows != case.after.1 {
        bad.push(format!("{}: FeeLedger cells differ", case.label));
    }
    let second: Vec<(u64, u64)> = cells
        .secondary_credits
        .iter()
        .map(|((_, k), v)| (*k, *v))
        .collect();
    if second != case.second {
        bad.push(format!("{}: second map differs", case.label));
    }
    let mut tracker = ReferralTracker::default();
    tracker.rate = RATE;
    let mut users = HashMap::new();
    users.insert(USER, ReferralUser::new(ledger, true));
    tracker.users = users;
    if tracker.active_discount(&USER) != case.discount {
        bad.push(format!("{}: selector discount differs", case.label));
    }
    bad
}

#[test]
fn referral_ledger_writers_match_the_interpreted_target() {
    let cases = parse();
    assert_eq!(cases.len(), 27);
    let bad: Vec<String> = cases.iter().flat_map(|c| replay(c, None)).collect();
    assert!(bad.is_empty(), "{bad:#?}");
    // Some case leaves each representation and each discount outcome.
    assert!(cases.iter().any(|c| c.after.0 == "tree"));
    assert!(
        cases
            .iter()
            .any(|c| c.before.0 == "tree" && c.after.0 == "deque")
    );
    assert!(cases.iter().any(|c| c.discount == 0.0));
    let seventy = cases
        .iter()
        .find(|c| c.label == "seventy keys from empty")
        .unwrap();
    assert_eq!(seventy.after.1.len(), 70, "no key is dropped");
}

#[test]
fn other_representation_limits_are_refuted() {
    let cases = parse();
    let fit: usize = cases.iter().map(|c| replay(c, Some((32, 64))).len()).sum();
    assert_eq!(fit, 0, "the #115 limits fit every case");
    for (below, at) in [(31, 64), (33, 64), (32, 63), (32, 65)] {
        let bad: usize = cases
            .iter()
            .map(|c| replay(c, Some((below, at))).len())
            .sum();
        assert!(bad > 0, "limits {below}/{at} fit every case");
    }
}
