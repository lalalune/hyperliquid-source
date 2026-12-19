//! RE-010 #3924. Weights builder 0x4224130 and the arm-21 tracker chain 0x3691520 -> 0x4224130 / 0x3f0e460 against
//! the interpreted node #115 functions.
//!
//! Reads `research/work-items/RE-010-node115-vote-tracker-weights/weights.tsv` and `chain.tsv`. Each row was derived
//! by interpreting node #115 (`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`) in
//! `tools/x86_115.py`: 0x4224130 on a staking state for weights.tsv, and the tracker 0x3691520 once per vote, with
//! 0x4224130 and 0x3f0e460 interpreted, for chain.tsv. Only the active-signer map builder 0x4224b30 is stubbed (it
//! answers the scenario's map). `l1_vote::tracker_weights` and `l1_vote::tracker_vote` must reproduce every row.
use action_dispatch::{
    action_wire::Address,
    l1_vote::{
        tracker_vote, tracker_weights, TrackedVote, TrackerStaking, TrackerTime, VoteRound, NICHE_BASE,
        TRACKER_WEIGHTS_RING_MAX,
    },
    selection::DispatchError,
};
use node115_staking::ActiveValidatorStake;
use std::cell::Cell;
use std::collections::{BTreeMap, BTreeSet};

const WEIGHTS: &str =
    include_str!("../../../research/work-items/RE-010-node115-vote-tracker-weights/weights.tsv");
const CHAIN: &str =
    include_str!("../../../research/work-items/RE-010-node115-vote-tracker-weights/chain.tsv");

/// verify.py's addresses: o<xx> is byte xx then 0x51..=0x63, s<xx> is byte xx then 0x91..=0xa3.
fn address(name: &str) -> Address {
    let (base, hex) = match name.split_at(1) {
        ("o", hex) => (0x50u8, hex),
        ("s", hex) => (0x90u8, hex),
        _ => panic!("address {name}"),
    };
    let first = u8::from_str_radix(hex, 16).unwrap();
    std::array::from_fn(|i| if i == 0 { first } else { base + i as u8 })
}

fn name(a: &Address) -> String {
    let owner: Address = std::array::from_fn(|i| if i == 0 { a[0] } else { 0x50 + i as u8 });
    let signer: Address = std::array::from_fn(|i| if i == 0 { a[0] } else { 0x90 + i as u8 });
    if *a == owner {
        format!("o{:02x}", a[0])
    } else if *a == signer {
        format!("s{:02x}", a[0])
    } else {
        panic!("unknown address")
    }
}

fn list(text: &str) -> Vec<&str> {
    if text == "none" || text == "-" {
        vec![]
    } else {
        text.split(',').collect()
    }
}

/// "form:items" -> items.
fn body(text: &str) -> &str {
    text.split_once(':').unwrap().1
}

fn stakes(text: &str) -> BTreeMap<Address, ActiveValidatorStake> {
    list(body(text))
        .into_iter()
        .map(|kv| {
            let (k, v) = kv.split_once('=').unwrap();
            let a = address(k);
            (
                a,
                ActiveValidatorStake { epoch_min_stake: 0xA000 + a[0] as u64, current_stake: v.parse().unwrap() },
            )
        })
        .collect()
}

fn profiles(text: &str) -> BTreeMap<Address, Address> {
    list(body(text))
        .into_iter()
        .map(|kv| {
            let (k, v) = kv.split_once('>').unwrap();
            (address(k), address(v))
        })
        .collect()
}

fn set(text: &str) -> BTreeSet<Address> {
    list(text).into_iter().map(address).collect()
}

fn weights_text(w: &BTreeMap<Address, u64>, ring_max: usize) -> String {
    let form = if w.len() <= ring_max { "ring" } else { "tree" };
    let items: Vec<String> = w.iter().map(|(k, v)| format!("{}={v}", name(k))).collect();
    format!("{form}:{}", if items.is_empty() { "none".to_string() } else { items.join(",") })
}

fn members_text(s: &BTreeSet<Address>) -> String {
    if s.is_empty() {
        "-".to_string()
    } else {
        s.iter().map(name).collect::<Vec<_>>().join(",")
    }
}

fn round_text(r: &Option<VoteRound>) -> String {
    match r {
        None => "none".to_string(),
        Some(r) => format!(
            "pending={};validators={};signers={}",
            r.pending as u8,
            members_text(&r.validators),
            members_text(&r.signers)
        ),
    }
}

/// Model variants: the faithful one and the model controls.
#[derive(Clone, Copy, PartialEq, Debug)]
enum Variant {
    Model,
    MinimumStake,
    OwnerWithoutProfileKept,
    OwnerTestedNotSigner,
    RingMax63,
    WeightsLive,
    SignerFractionLive,
}

fn weights_for(
    v: Variant,
    stakes: &BTreeMap<Address, ActiveValidatorStake>,
    active: &BTreeSet<Address>,
    profiles: &BTreeMap<Address, Address>,
) -> BTreeMap<Address, u64> {
    match v {
        Variant::MinimumStake => tracker_weights(stakes, active, |o| profiles.get(o).copied())
            .into_keys()
            .map(|k| (k, stakes[&k].epoch_min_stake))
            .collect(),
        // A lookup error keeps the owner instead of leaving it out.
        Variant::OwnerWithoutProfileKept => stakes
            .iter()
            .filter(|(o, _)| profiles.get(*o).is_none_or(|s| active.contains(s)))
            .map(|(o, s)| (*o, s.current_stake))
            .collect(),
        Variant::OwnerTestedNotSigner => {
            tracker_weights(stakes, active, |o| profiles.get(o).map(|_| *o))
        }
        _ => tracker_weights(stakes, active, |o| profiles.get(o).copied()),
    }
}

fn ring_max(v: Variant) -> usize {
    if v == Variant::RingMax63 {
        63
    } else {
        TRACKER_WEIGHTS_RING_MAX
    }
}

/// Rows of weights.tsv the variant gets wrong.
fn weights_disagreements(v: Variant) -> Vec<String> {
    let mut lines = WEIGHTS.lines();
    assert_eq!(
        lines.next().unwrap(),
        "scenario\tstakes\tprofiles\tactive\tweights\tactive_calls\tfrees"
    );
    let mut bad = vec![];
    for line in lines {
        let f: Vec<&str> = line.split('\t').collect();
        assert_eq!(f.len(), 7, "{line}");
        assert_eq!(f[5], "1", "0x4224130 builds the active map once: {line}");
        let got = weights_for(v, &stakes(f[1]), &set(body(f[3])), &profiles(f[2]));
        if weights_text(&got, ring_max(v)) != f[4] {
            bad.push(f[0].to_string());
        }
    }
    bad
}

struct Scenario {
    name: String,
    stakes: BTreeMap<Address, ActiveValidatorStake>,
    profiles: BTreeMap<Address, Address>,
    active: BTreeSet<Address>,
    signer_set: BTreeSet<Address>,
    second: f64,
    steps: Vec<Vec<String>>,
}

fn scenarios() -> Vec<Scenario> {
    let mut lines = CHAIN.lines();
    assert_eq!(
        lines.next().unwrap(),
        "scenario\tstep\taction\tresult\tentries\tentry\tround\tactive_calls"
    );
    let mut out: Vec<Scenario> = vec![];
    for line in lines {
        let f: Vec<String> = line.split('\t').map(str::to_string).collect();
        assert_eq!(f.len(), 8, "{line}");
        if f[2] == "setup" {
            let kv: BTreeMap<&str, &str> = f[3].split(';').map(|p| p.split_once('=').unwrap()).collect();
            out.push(Scenario {
                name: f[0].clone(),
                stakes: stakes(kv["stakes"]),
                profiles: profiles(kv["profiles"]),
                active: set(body(kv["active"])),
                signer_set: set(kv["set"]),
                second: kv["second"].parse().unwrap(),
                steps: vec![],
            });
        } else {
            let sc = out.last_mut().unwrap();
            assert_eq!(sc.name, f[0]);
            sc.steps.push(f);
        }
    }
    out
}

fn entry_matches(e: &TrackedVote, text: &str, v: Variant) -> bool {
    let kv: BTreeMap<&str, &str> = text.split(';').map(|p| p.split_once('=').unwrap()).collect();
    weights_text(&e.weights, ring_max(v)) == kv["weights"]
        && e.fraction.to_bits() == kv["fraction"].parse::<f64>().unwrap().to_bits()
        && e.signer_fraction.to_bits() == kv["second"].parse::<f64>().unwrap().to_bits()
        && (e.finished as u8).to_string() == kv["finished"]
}

/// Rows of chain.tsv the variant gets wrong, as "scenario/step".
fn chain_disagreements(v: Variant) -> Vec<String> {
    let time = TrackerTime { days: 739_604, secs: 45_296, nanos: 789_000_000 };
    let mut bad = vec![];
    let mut rows = 0;
    for mut sc in scenarios() {
        let mut tracked: BTreeMap<Vec<u8>, TrackedVote> = BTreeMap::new();
        let mut second = sc.second;
        for f in &sc.steps.clone() {
            rows += 1;
            let (kind, arg) = f[2].split_once(':').unwrap();
            match kind {
                "stake" => {
                    let (who, val) = arg.split_once('=').unwrap();
                    let a = address(who);
                    sc.stakes.get_mut(&a).unwrap().current_stake = val.parse().unwrap();
                    assert_eq!(f[3], "edit");
                    continue;
                }
                "active" => {
                    sc.active.remove(&address(&format!("s{}", &arg[1..])));
                    continue;
                }
                "second" => {
                    second = arg.parse().unwrap();
                    continue;
                }
                _ => {}
            }
            let voter = address(kind);
            let key = arg.as_bytes().to_vec();
            if v == Variant::WeightsLive {
                let w = weights_for(v, &sc.stakes, &sc.active, &sc.profiles);
                for e in tracked.values_mut() {
                    e.weights = w.clone();
                }
            }
            if v == Variant::SignerFractionLive {
                for e in tracked.values_mut() {
                    e.signer_fraction = second;
                }
            }
            let calls = Cell::new(0u32);
            let profiles = sc.profiles.clone();
            let staking = TrackerStaking {
                stakes: &sc.stakes,
                signer_set: &sc.signer_set,
                signer_of: |o: &Address| profiles.get(o).copied(),
            };
            let active = || {
                calls.set(calls.get() + 1);
                sc.active.clone()
            };
            let reply = if matches!(v, Variant::Model | Variant::RingMax63 | Variant::WeightsLive
                | Variant::SignerFractionLive)
            {
                tracker_vote(&mut tracked, key.clone(), NICHE_BASE, &voter, time, second, &staking, active)
            } else {
                // Weights variants: build the entry's weights with the control, then run the faithful chain on it.
                let fresh = !tracked.contains_key(&key);
                let r = tracker_vote(&mut tracked, key.clone(), NICHE_BASE, &voter, time, second, &staking, active);
                if fresh {
                    if let Some(e) = tracked.get_mut(&key) {
                        e.weights = weights_for(v, &sc.stakes, &sc.active, &sc.profiles);
                    }
                }
                r
            };
            let result = match reply {
                Ok(b) => format!("ok:{}", b as u8),
                Err(DispatchError::Rejected(w)) => format!("err:{w:#x}"),
                Err(e) => format!("{e:?}"),
            };
            let entry = tracked.get(&key);
            let ok = result == f[3]
                && tracked.len().to_string() == f[4]
                && match entry {
                    None => f[5] == "-" && f[6] == "-",
                    Some(e) => entry_matches(e, &f[5], v) && round_text(&e.round) == f[6],
                }
                && calls.get().to_string() == f[7];
            if !ok {
                bad.push(format!("{}/{}", sc.name, f[1]));
            }
        }
    }
    assert_eq!(rows, 126);
    bad
}

#[test]
fn weights_match_interpreted_node() {
    assert_eq!(WEIGHTS.lines().count(), 28);
    assert_eq!(weights_disagreements(Variant::Model), Vec::<String>::new());
}

#[test]
fn chain_matches_interpreted_node() {
    assert_eq!(scenarios().len(), 20);
    assert_eq!(chain_disagreements(Variant::Model), Vec::<String>::new());
    let count = |p: &str| CHAIN.lines().filter(|l| l.split('\t').nth(3) == Some(p)).count();
    assert_eq!((count("ok:1"), count("ok:0"), count("err:0x98"), count("err:0x95")), (18, 99, 4, 2));
}

#[test]
fn model_controls_are_detected() {
    for v in [
        Variant::MinimumStake,
        Variant::OwnerWithoutProfileKept,
        Variant::OwnerTestedNotSigner,
        Variant::RingMax63,
    ] {
        let n = weights_disagreements(v).len();
        println!("weights control {v:?}: {n} rows disagree");
        assert!(n > 0, "weights control {v:?} is not detected");
    }
    for v in [
        Variant::MinimumStake,
        Variant::OwnerWithoutProfileKept,
        Variant::OwnerTestedNotSigner,
        Variant::WeightsLive,
        Variant::SignerFractionLive,
    ] {
        let n = chain_disagreements(v).len();
        println!("chain control {v:?}: {n} rows disagree");
        assert!(n > 0, "chain control {v:?} is not detected");
    }
}
