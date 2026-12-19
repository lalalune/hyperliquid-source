//! RE-010 #3924. Vote add 0x3f0e460 / 0x368eeb0 / 0x3686fc0 / 0x41f7c40 of the l1 vote tracker against the
//! interpreted node #115 functions.
//!
//! Reads `research/work-items/RE-010-node115-vote-add-quorum/cases.tsv`. Each scenario was derived by calling
//! 0x3f0e460 of node #115 (`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`) once per vote in
//! `tools/x86_115.py`, on the raw signature tracker value a new tracked vote starts with, with every callee
//! interpreted. `l1_vote::add_vote` must give the same answer and leave the same round after every vote.
use action_dispatch::{
    action_wire::Address,
    l1_vote::{add_vote, quorum_reached, VoteRound},
};
use std::collections::{BTreeMap, BTreeSet};

const CASES: &str =
    include_str!("../../../research/work-items/RE-010-node115-vote-add-quorum/cases.tsv");

/// verify.py's members: a<i> is 0x10 + 4 * i followed by 1..=19; x is 0x05 followed by 1..=19.
fn member(name: &str) -> Address {
    let first = match name {
        "x" => 0x05,
        a => 0x10 + 4 * a.strip_prefix('a').unwrap().parse::<u8>().unwrap(),
    };
    std::array::from_fn(|i| if i == 0 { first } else { i as u8 })
}

fn index(name: &str) -> u8 {
    name.strip_prefix('a').unwrap().parse().unwrap()
}

/// "a0..a3,a5" -> [a0, a1, a2, a3, a5].
fn members(text: &str) -> Vec<Address> {
    if text == "none" || text == "-" {
        return Vec::new();
    }
    text.split(',')
        .flat_map(|part| match part.split_once("..") {
            Some((a, b)) => (index(a)..=index(b))
                .map(|i| member(&format!("a{i}")))
                .collect(),
            None => vec![member(part)],
        })
        .collect()
}

/// verify.py's set text: runs of three or more written a<i>..a<j>, "-" when empty.
fn names(set: &BTreeSet<Address>) -> String {
    let mut idx: Vec<u8> = set.iter().map(|a| (a[0] - 0x10) / 4).collect();
    idx.sort();
    let mut parts = Vec::new();
    let mut run: Vec<u8> = Vec::new();
    for i in idx.into_iter().map(Some).chain([None]) {
        if !run.is_empty() && (i.is_none() || i != Some(run[run.len() - 1] + 1)) {
            if run.len() >= 3 {
                parts.push(format!("a{}..a{}", run[0], run[run.len() - 1]));
            } else {
                parts.extend(run.iter().map(|j| format!("a{j}")));
            }
            run.clear();
        }
        if let Some(i) = i {
            run.push(i);
        }
    }
    if parts.is_empty() {
        "-".into()
    } else {
        parts.join(",")
    }
}

fn state(round: &Option<VoteRound>) -> String {
    match round {
        None => "none".into(),
        Some(r) => format!(
            "pending={};validators={};signers={}",
            r.pending as u8,
            names(&r.validators),
            names(&r.signers)
        ),
    }
}

fn fraction(text: &str) -> f64 {
    match text {
        "2/3" => 2.0 / 3.0,
        "nan" => f64::NAN,
        t => t.parse().unwrap(),
    }
}

struct Step {
    vote: String,
    result: String,
    state: String,
}

struct Scenario {
    name: String,
    weights: BTreeMap<Address, u64>,
    fraction: f64,
    second: f64,
    signer_set: BTreeSet<Address>,
    steps: Vec<Step>,
}

fn scenarios() -> Vec<Scenario> {
    let mut lines = CASES.lines();
    assert_eq!(
        lines.next(),
        Some("scenario\tweights\tform\tfraction\tsecond\tstaking_set\tstep\tvote\tresult\tstate")
    );
    let mut out: Vec<Scenario> = Vec::new();
    for line in lines {
        let f: Vec<&str> = line.split('\t').collect();
        assert_eq!(f.len(), 10, "{line}");
        let name = format!("{}/{}", f[0], f[2]);
        if out.last().map(|s| s.name != name).unwrap_or(true) {
            // "a0..a39=1" is one group with a single stake; otherwise one a<i>=<stake> entry per member.
            let weights: BTreeMap<Address, u64> = if f[1].contains("..") {
                let (group, stake) = f[1].split_once('=').unwrap();
                members(group)
                    .into_iter()
                    .map(|a| (a, stake.parse().unwrap()))
                    .collect()
            } else {
                f[1].split(',')
                    .map(|kv| {
                        let (k, v) = kv.split_once('=').unwrap();
                        (member(k), v.parse().unwrap())
                    })
                    .collect()
            };
            out.push(Scenario {
                name: name.clone(),
                weights,
                fraction: fraction(f[3]),
                second: fraction(f[4]),
                signer_set: members(f[5]).into_iter().collect(),
                steps: Vec::new(),
            });
        }
        out.last_mut().unwrap().steps.push(Step {
            vote: f[7].into(),
            result: f[8].into(),
            state: f[9].into(),
        });
    }
    out
}

type Add = fn(
    &mut Option<VoteRound>,
    &BTreeMap<Address, u64>,
    f64,
    f64,
    &BTreeSet<Address>,
    &Address,
) -> bool;

/// Replays every scenario; returns the (scenario, step) pairs where `add` disagrees with the table.
fn disagreements(add: Add) -> Vec<String> {
    let mut bad = Vec::new();
    for sc in scenarios() {
        let (mut fraction, mut second) = (sc.fraction, sc.second);
        let mut round = None;
        for (i, step) in sc.steps.iter().enumerate() {
            let result = if let Some(f) = step.vote.strip_prefix("w=") {
                fraction = self::fraction(f);
                "edit".to_string()
            } else if let Some(f) = step.vote.strip_prefix("s=") {
                second = self::fraction(f);
                "edit".to_string()
            } else {
                let fired = add(
                    &mut round,
                    &sc.weights,
                    fraction,
                    second,
                    &sc.signer_set,
                    &member(&step.vote),
                );
                fired.to_string()
            };
            if result != step.result || state(&round) != step.state {
                bad.push(format!("{}#{}", sc.name, i));
            }
        }
    }
    bad
}

#[test]
fn add_vote_matches_interpreted_node() {
    let all = scenarios();
    assert_eq!(all.len(), 35);
    let steps: Vec<&Step> = all.iter().flat_map(|s| &s.steps).collect();
    assert_eq!(steps.len(), 201);
    assert_eq!(steps.iter().filter(|s| s.result == "true").count(), 25);
    assert_eq!(steps.iter().filter(|s| s.result == "edit").count(), 5);
    assert_eq!(disagreements(add_vote), Vec::<String>::new());
}

/// Model controls. Swapping the order of the two slots is not one: both inserts happen in the same call, so the
/// answer and the round after it are the same either way.
#[derive(Clone, Copy)]
enum Mutation {
    NoBeforeCheck,
    SignerNeedsWeight,
    SignersIgnored,
    PendingKept,
    SecondAtLeast,
    NoZeroBypass,
}

fn mutated(
    m: Mutation,
    round: &mut Option<VoteRound>,
    weights: &BTreeMap<Address, u64>,
    fraction: f64,
    second: f64,
    set: &BTreeSet<Address>,
    voter: &Address,
) -> bool {
    let share = |voters: &BTreeSet<Address>| {
        if second == 0.0 && !matches!(m, Mutation::NoZeroBypass) {
            return true;
        }
        let count = voters.iter().filter(|v| set.contains(*v)).count() as f64;
        match m {
            Mutation::SecondAtLeast => count >= set.len() as f64 * second,
            Mutation::SignersIgnored => true,
            _ => count > set.len() as f64 * second,
        }
    };
    let quorum =
        |r: &VoteRound| quorum_reached(weights, fraction, &r.validators) && share(&r.signers);
    let mut fired = false;
    for as_validator in [true, false] {
        let admitted = if as_validator {
            weights.contains_key(voter)
        } else {
            set.contains(voter)
                && (!matches!(m, Mutation::SignerNeedsWeight) || weights.contains_key(voter))
        };
        if !admitted {
            continue;
        }
        let r = round.get_or_insert_with(|| VoteRound {
            pending: true,
            validators: BTreeSet::new(),
            signers: BTreeSet::new(),
        });
        let before = match m {
            Mutation::NoBeforeCheck => !r.pending,
            _ => !r.pending || quorum(r),
        };
        if as_validator {
            r.validators.insert(*voter);
        } else {
            r.signers.insert(*voter);
        }
        if !before && quorum(r) {
            if !matches!(m, Mutation::PendingKept) {
                r.pending = false;
            }
            fired = true;
        }
    }
    fired
}

#[test]
fn model_controls_are_detected() {
    const MUTATIONS: [Mutation; 6] = [
        Mutation::NoBeforeCheck,
        Mutation::SignerNeedsWeight,
        Mutation::SignersIgnored,
        Mutation::PendingKept,
        Mutation::SecondAtLeast,
        Mutation::NoZeroBypass,
    ];
    fn check<const M: usize>() -> usize {
        disagreements(|r, w, f, s, set, v| mutated(MUTATIONS[M], r, w, f, s, set, v)).len()
    }
    let counts = [
        check::<0>(),
        check::<1>(),
        check::<2>(),
        check::<3>(),
        check::<4>(),
        check::<5>(),
    ];
    eprintln!("model controls (rows disagreeing): {counts:?}");
    assert!(counts.iter().all(|&c| c > 0), "{counts:?}");
}
