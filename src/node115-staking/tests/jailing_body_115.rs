//! Replays RE-008-i3928-jailing-body-emulation/vectors.tsv: node #115 jailing body
//! 0x3c3c260 interpreted on its own bytes (manual unjail with every map access live,
//! the self-jail call, the vote-to-jail record and exemption gates, and the
//! stake-weighted median tail of vote-to-jail).

use std::collections::{BTreeMap, BTreeSet};

use node115_staking::jailing::{
    Address, JailingAction, JailingError, JailingState, JailingTime, weighted_median_jail_until,
};

const VECTORS: &str =
    include_str!("../../../research/work-items/RE-008-i3928-jailing-body-emulation/vectors.tsv");

fn byte_addr(hex: &str) -> Address {
    [u8::from_str_radix(hex, 16).unwrap(); 20]
}

fn time(s: &str) -> JailingTime {
    let f: Vec<&str> = s.split(',').collect();
    JailingTime::new(f[0].parse().unwrap(), f[1].parse().unwrap(), f[2].parse().unwrap())
}

fn fields(s: &str) -> BTreeMap<&str, &str> {
    s.split(';').map(|kv| kv.split_once('=').unwrap()).collect()
}

fn addrs(s: &str) -> BTreeSet<Address> {
    let s = s.trim_end_matches("/tree");
    if s == "-" {
        return BTreeSet::new();
    }
    s.split('+').map(byte_addr).collect()
}

fn times(s: &str) -> BTreeMap<Address, JailingTime> {
    let s = s.trim_end_matches("/tree");
    if s == "-" {
        return BTreeMap::new();
    }
    s.split('+')
        .map(|row| {
            let (k, t) = row.split_once('@').unwrap();
            (byte_addr(k), time(t))
        })
        .collect()
}

#[test]
fn jailing_body_vectors_match_the_model() {
    let mut counts = BTreeMap::new();
    for line in VECTORS.lines().skip(1) {
        let col: Vec<&str> = line.split('\t').collect();
        let (arm, case, inputs, status, payload, post) = (col[0], col[1], col[2], col[3], col[4], col[5]);
        *counts.entry(arm).or_insert(0) += 1;
        match arm {
            "unjail" => {
                let f = fields(inputs);
                let signer = byte_addr(f["signer"]);
                let mut s = JailingState {
                    disabled_validators: addrs(f["disabled"]),
                    jailed_validators: addrs(f["jailed"]),
                    exempt_validators: addrs(f["exempt"]),
                    jailed_until: times(f["until"]),
                    last_manual_unjail: times(f["last"]),
                    ..JailingState::default()
                };
                let before = s.clone();
                let got = s.apply_action(signer, time(f["now"]), JailingAction::ManualUnjail, false);
                let code = got.map_or_else(JailingError::status_code, |()| 0x1a2);
                assert_eq!(format!("{code:#x}"), status, "{case}");
                match got {
                    Err(JailingError::JailedUntil(t)) => assert_eq!(t, time(payload), "{case}"),
                    _ => assert_eq!(payload, "-", "{case}"),
                }
                let p = fields(post);
                assert_eq!(s.jailed_validators, addrs(p["jailed"]), "{case}");
                assert_eq!(s.last_manual_unjail, times(p["last"]), "{case}");
                assert_eq!(s.jailed_until, before.jailed_until, "{case}: jailed_until untouched");
            }
            "self_jail" => {
                let signer = byte_addr(fields(inputs)["signer"]);
                let mut s = JailingState::default();
                let got = s.apply_action(signer, JailingTime::EPOCH, JailingAction::SelfJail, false);
                assert_eq!(got, Ok(()), "{case}");
                assert_eq!(status, "0x1a2", "{case}");
                // The body passes Option<Time>::None (dword 0 at 0x3c3c29f) to 0x3c35a10.
                assert!(post.ends_with("until=None)"), "{case}");
                assert!(s.jailed_validators.contains(&signer) && s.jailed_until.is_empty(), "{case}");
            }
            "median" => {
                let rows: Vec<(Option<JailingTime>, u64)> = inputs
                    .split('+')
                    .map(|r| {
                        let (t, w) = r.rsplit_once('*').unwrap();
                        ((t != "none").then(|| time(t)), w.parse().unwrap())
                    })
                    .collect();
                let got = weighted_median_jail_until(&rows);
                assert_eq!(status, "0x1a2", "{case}");
                match got {
                    Some(t) => assert_eq!((t, post), (time(payload), "jail"), "{case}"),
                    None => assert_eq!((payload, post), ("-", "none"), "{case}"),
                }
            }
            "vote_gate" => {
                let f = fields(inputs);
                let (voter, target) = (byte_addr(f["voter"]), byte_addr(f["target"]));
                let mut s = JailingState::default();
                if f["record"] != "other" {
                    s.active_validators.insert(target, 1);
                }
                match f["extra"] {
                    "exempt" => drop(s.exempt_validators.insert(target)),
                    "exempt_other" => drop(s.exempt_validators.insert([0x66; 20])),
                    "disabled_ring" | "disabled_tree" => drop(s.disabled_validators.insert(target)),
                    _ => {}
                }
                // Only the voter and a heavier third validator carry weight: one vote never reaches quorum.
                let weights = BTreeMap::from([(voter, 1), ([0x44; 20], 100)]);
                s.vote_to_jail(voter, target, JailingTime::new(738_000, 0, 0), Some(&weights));
                let voted = !s.jail_votes.is_empty();
                assert_eq!((status, post), ("0x1a2", if voted { "vote" } else { "no_vote" }), "{case}");
                assert!(s.jailed_validators.is_empty(), "{case}");
            }
            other => panic!("unknown arm {other}"),
        }
    }
    assert_eq!(counts, BTreeMap::from([("median", 17), ("self_jail", 3), ("unjail", 43), ("vote_gate", 7)]));
}
