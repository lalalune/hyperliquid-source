//! RE-010 #3924. The per-entry voter query 0x3f0ed80 of the l1 vote tracker against interpreted node #115.
//!
//! Reads `research/work-items/RE-010-node115-vote-tracker-voter-query/cases.tsv`. Each row was derived by
//! interpreting 0x3f0ed80 and the compact-set search 0x4555910 of node #115
//! (`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`) in `tools/x86_115.py`, on tracked values
//! written in every storage form or built by #115's own vote add 0x3f0e460. `l1_vote::round_holds` must give the
//! same answer for every (validator, signer) pair, and `entries_with_voter` feeds the 999-entry admission limit.
use action_dispatch::{
    action_wire::Address,
    l1_vote::{
        entries_with_voter, round_holds, tracker_admission, TrackedVote, TrackerTime, VoteRound,
        TRACKER_VOTER_LIMIT,
    },
    selection::DispatchError,
};
use std::collections::{BTreeMap, BTreeSet};

const CASES: &str =
    include_str!("../../../research/work-items/RE-010-node115-vote-tracker-voter-query/cases.tsv");

fn member(i: u8) -> Address {
    let mut a: Address = std::array::from_fn(|j| j as u8);
    a[0] = 0x10 + 4 * i;
    a
}

fn address(name: &str) -> Address {
    let mut a: Address = std::array::from_fn(|j| j as u8);
    match name {
        "x" => a[0] = 0x05,
        "y" => a[0] = 0x12,
        "z" => a[0] = 0xff,
        "w" => {
            a = member(1);
            a[19] = 0x14;
        }
        _ => a = member(name[1..].parse().unwrap()),
    }
    a
}

/// `a0..a3,a5,x` as addresses; `-` is empty.
fn set(text: &str) -> BTreeSet<Address> {
    let mut out = BTreeSet::new();
    if text == "-" {
        return out;
    }
    for part in text.split(',') {
        match part.split_once("..") {
            Some((a, b)) => {
                let (a, b): (u8, u8) = (a[1..].parse().unwrap(), b[1..].parse().unwrap());
                out.extend((a..=b).map(member));
            }
            None => {
                out.insert(address(part));
            }
        }
    }
    out
}

fn slot(text: &str) -> Option<Address> {
    (text != "-").then(|| address(text))
}

struct Row {
    name: String,
    round: Option<VoteRound>,
    validator: Option<Address>,
    signer: Option<Address>,
    node: bool,
}

fn rows() -> Vec<Row> {
    let mut lines = CASES.lines();
    assert!(lines
        .next()
        .unwrap()
        .starts_with("scenario\tsource\trounds\trecords\t"));
    lines
        .map(|line| {
            let c: Vec<&str> = line.split('\t').collect();
            assert_eq!(c.len(), 10, "{line}");
            // No round map row, or a round whose record deque is empty: nothing to hold the voter.
            let absent = c[2].starts_with("none") || c[3].starts_with("none") || c[4] == "-";
            let round = (!absent).then(|| VoteRound {
                pending: true,
                validators: set(c[6]),
                signers: set(c[7]),
            });
            let (v, s) = c[8].split_once(',').unwrap();
            Row {
                name: format!("{} {}", c[0], c[8]),
                round,
                validator: slot(v.strip_prefix("v=").unwrap()),
                signer: slot(s.strip_prefix("s=").unwrap()),
                node: match c[9] {
                    "true" => true,
                    "false" => false,
                    other => panic!("{line}: result {other}"),
                },
            }
        })
        .collect()
}

#[test]
fn round_holds_agrees_with_interpreted_query() {
    let rows = rows();
    for row in &rows {
        let got = round_holds(
            row.round.as_ref(),
            row.validator.as_ref(),
            row.signer.as_ref(),
        );
        assert_eq!(got, row.node, "{}", row.name);
        // The pending byte is not read.
        if let Some(round) = &row.round {
            let settled = VoteRound {
                pending: false,
                ..round.clone()
            };
            let again = round_holds(Some(&settled), row.validator.as_ref(), row.signer.as_ref());
            assert_eq!(again, row.node, "{}: pending", row.name);
        }
    }
    assert_eq!(rows.len(), 1461);
    assert_eq!(rows.iter().filter(|r| r.node).count(), 614);
}

type Model = fn(Option<&VoteRound>, Option<&Address>, Option<&Address>) -> bool;

#[test]
fn model_controls_disagree_with_the_node() {
    let rows = rows();
    let controls: [(&str, Model); 5] = [
        ("signers ignored", |r, v, _| {
            r.is_some_and(|r| v.is_some_and(|v| r.validators.contains(v)))
        }),
        ("tags ignored", |r, v, s| {
            let v = v.or(s);
            let s = s.or(v);
            round_holds(r, v, s)
        }),
        ("both required", |r, v, s| {
            r.is_some_and(|r| {
                v.is_some_and(|v| r.validators.contains(v))
                    && s.is_some_and(|s| r.signers.contains(s))
            })
        }),
        ("slots crossed", |r, v, s| round_holds(r, s, v)),
        ("either set for either slot", |r, v, s| {
            r.is_some_and(|r| {
                [v, s]
                    .into_iter()
                    .flatten()
                    .any(|a| r.validators.contains(a) || r.signers.contains(a))
            })
        }),
    ];
    for (name, model) in controls {
        let diverging = rows
            .iter()
            .filter(|r| model(r.round.as_ref(), r.validator.as_ref(), r.signer.as_ref()) != r.node)
            .count();
        assert!(diverging > 0, "control {name} agrees with every row");
    }
}

fn entry(validators: &[Address], signers: &[Address], finished: bool) -> TrackedVote {
    TrackedVote {
        weights: BTreeMap::new(),
        fraction: 2.0 / 3.0,
        expires: TrackerTime {
            days: 1,
            secs: 0,
            nanos: 0,
        },
        finished,
        signer_fraction: 0.25,
        round: Some(VoteRound {
            pending: !finished,
            validators: validators.iter().copied().collect(),
            signers: signers.iter().copied().collect(),
        }),
    }
}

/// The admission prefix with the derived query: entries holding the voter as validator or signer count,
/// finished or not; an entry without a round does not.
#[test]
fn voter_limit_counts_rounds_that_hold_the_voter() {
    let voter = member(3);
    let other = member(4);
    let validators: BTreeSet<Address> = [voter].into();
    let admit = |tracked: &BTreeMap<u32, TrackedVote>| {
        tracker_admission(
            false,
            &validators,
            true,
            &voter,
            entries_with_voter(tracked, &voter),
        )
    };
    let mut tracked = BTreeMap::new();
    for k in 0..999u32 {
        let e = match k % 3 {
            0 => entry(&[voter], &[], false),
            1 => entry(&[], &[voter], true),
            _ => entry(&[voter, other], &[voter], false),
        };
        tracked.insert(k, e);
    }
    tracked.insert(5000, entry(&[other], &[other], false));
    tracked.insert(
        5001,
        TrackedVote {
            round: None,
            ..entry(&[], &[], false)
        },
    );
    assert_eq!(entries_with_voter(&tracked, &voter), 999);
    assert_eq!(admit(&tracked), Ok(()));
    tracked.insert(999, entry(&[], &[voter], true));
    assert_eq!(entries_with_voter(&tracked, &voter), 1000);
    assert_eq!(
        admit(&tracked),
        Err(DispatchError::Rejected(TRACKER_VOTER_LIMIT))
    );
    assert_eq!(entries_with_voter(&tracked, &other), 334);
}
