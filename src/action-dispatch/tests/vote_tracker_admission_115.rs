//! RE-010 #3924. Admission prefix of the arm-21 vote tracker 0x3691520 (slot 0x64e79a0) against the interpreted
//! node #115 function.
//!
//! Reads `research/work-items/RE-010-node115-vote-tracker-admission/cases.tsv`. Each row was derived by
//! interpreting 0x3691520 of node #115 (`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`) in
//! `tools/x86_115.py` from its entry to 0x369189f or its early return, with the validator-set search and the
//! tracker-map walk interpreted and the per-entry voter query 0x3f0ed80 stubbed. `l1_vote::tracker_admission`
//! must give the same outcome on every row.
use action_dispatch::{
    action_wire::Address,
    l1_vote::{tracker_admission, TRACKER_VOTER_ENTRIES_MAX},
    selection::DispatchError,
};
use std::collections::BTreeSet;

const CASES: &str =
    include_str!("../../../research/work-items/RE-010-node115-vote-tracker-admission/cases.tsv");

fn voter() -> Address {
    std::array::from_fn(|i| 0x50 + i as u8)
}

/// Same addresses as verify.py: the voter with its first byte replaced.
fn addr(first: u8) -> Address {
    let mut a = voter();
    a[0] = first;
    a
}

fn set(name: &str) -> BTreeSet<Address> {
    let v = voter();
    let mut last = voter();
    last[19] ^= 1;
    let members: Vec<Address> = match name {
        "none" => vec![],
        "leaf_member" => vec![addr(0x20), addr(0x40), v, addr(0x60), addr(0x70)],
        "leaf_below_all" => vec![addr(0x60), addr(0x61), addr(0x62)],
        "leaf_above_all" => vec![addr(0x20), addr(0x21), addr(0x22)],
        "leaf_between" => vec![addr(0x20), addr(0x40), addr(0x60), addr(0x70)],
        "leaf_last_byte_differs" => vec![addr(0x20), last, addr(0x70)],
        "tree_member_root" => vec![
            addr(0x10),
            addr(0x20),
            v,
            addr(0x60),
            addr(0x70),
            addr(0x71),
        ],
        "tree_member_leaf" => vec![
            addr(0x10),
            addr(0x20),
            addr(0x30),
            addr(0x40),
            v,
            addr(0x60),
            addr(0x70),
        ],
        "tree_absent" => [0x10, 0x20, 0x30, 0x40, 0x60, 0x70, 0x71]
            .map(addr)
            .to_vec(),
        other => panic!("unknown set {other}"),
    };
    members.into_iter().collect()
}

struct Row {
    name: String,
    skip: bool,
    validators: BTreeSet<Address>,
    enabled: bool,
    voted: usize,
    expected: Result<(), DispatchError>,
}

fn byte(text: &str) -> u8 {
    u8::from_str_radix(text.strip_prefix("0x").unwrap(), 16).unwrap()
}

fn rows() -> Vec<Row> {
    let mut lines = CASES.lines();
    assert_eq!(
        lines.next().unwrap(),
        "scenario\tbypass\tset\tenabled\tmap\tentries\tvoted\tresult\tset_compares\tvisits\tdrop"
    );
    lines
        .map(|line| {
            let c: Vec<&str> = line.split('\t').collect();
            assert_eq!(c.len(), 11, "{line}");
            let expected = match c[7] {
                "continue" => Ok(()),
                "err:0x98" => Err(DispatchError::Rejected(0x98)),
                "err:0x38" => Err(DispatchError::Rejected(0x38)),
                other => panic!("unexpected result {other} in {line}"),
            };
            // An error drops the clone; admission writes nothing and drops nothing.
            assert_eq!(c[10] == "clone", expected.is_err(), "{line}");
            Row {
                name: c[0].to_string(),
                skip: byte(c[1]) != 0,
                validators: set(c[2]),
                enabled: byte(c[3]) != 0,
                voted: c[6].parse().unwrap(),
                expected,
            }
        })
        .collect()
}

type Model = fn(bool, &BTreeSet<Address>, bool, &Address, usize) -> Result<(), DispatchError>;

fn agrees(model: Model) -> Result<usize, String> {
    let all = rows();
    for row in &all {
        if model(row.skip, &row.validators, row.enabled, &voter(), row.voted) != row.expected {
            return Err(row.name.clone());
        }
    }
    Ok(all.len())
}

#[test]
fn tracker_admission_matches_interpreted_node() {
    assert_eq!(agrees(tracker_admission).unwrap(), 45);
    assert_eq!(TRACKER_VOTER_ENTRIES_MAX, 999);
}

#[test]
fn model_controls_are_detected() {
    let controls: [(&str, Model); 5] = [
        ("limit 1000", |s, v, e, a, n| {
            tracker_admission(s, v, e, a, n.saturating_sub(1))
        }),
        ("membership always checked", |_, v, e, a, n| {
            tracker_admission(false, v, e, a, n)
        }),
        ("enabled byte ignored", |s, v, _, a, n| {
            tracker_admission(s, v, true, a, n)
        }),
        ("limit word 0x98", |s, v, e, a, n| {
            tracker_admission(s, v, e, a, n).map_err(|_| DispatchError::Rejected(0x98))
        }),
        ("limit before membership", |s, v, e, a, n| {
            if n > TRACKER_VOTER_ENTRIES_MAX {
                return Err(DispatchError::Rejected(0x38));
            }
            tracker_admission(s, v, e, a, 0)
        }),
    ];
    for (label, model) in controls {
        assert!(agrees(model).is_err(), "control not detected: {label}");
    }
}
