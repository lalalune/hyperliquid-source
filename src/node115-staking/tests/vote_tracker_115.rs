//! Replays RE-008-i3928-vote-tracker-emulation/vectors.tsv: the node #115 jail-vote tracker
//! insert 0x368fa30 and drain 0x3676a30 interpreted on their own bytes over vote sequences
//! (`tracker` rows), and the same sequences through the jailing body 0x3c3c260 with the
//! tracker, drain, projection 0x3d6f520 and median live (`body` rows).

use std::collections::{BTreeMap, BTreeSet};

use node115_staking::jailing::{Address, JailingState, JailingTime};

const VECTORS: &str =
    include_str!("../../../research/work-items/RE-008-i3928-vote-tracker-emulation/vectors.tsv");

const PREFILL_VOTER: u8 = 0x11;
const PREFILL_TIME: JailingTime = JailingTime::new(738_000, 0, 0);

/// Prefilled target i: f0, i as two big-endian bytes, 17 zero bytes (emulate.py `prefill_key`).
fn prefill_key(i: u16) -> Address {
    let mut k = [0u8; 20];
    k[0] = 0xf0;
    k[1..3].copy_from_slice(&i.to_be_bytes());
    k
}

/// `11` is twenty bytes of 0x11; `f00007` is a prefilled target.
fn key(hex: &str) -> Address {
    if hex.len() == 6 {
        let i = u16::from_str_radix(&hex[2..], 16).unwrap();
        assert_eq!(&hex[..2], "f0");
        return prefill_key(i);
    }
    [u8::from_str_radix(hex, 16).unwrap(); 20]
}

fn fmt_key(k: &Address) -> String {
    if k[0] == 0xf0 {
        format!("{:02x}{:02x}{:02x}", k[0], k[1], k[2])
    } else {
        format!("{:02x}", k[0])
    }
}

fn time(s: &str) -> JailingTime {
    let f: Vec<&str> = s.split(',').collect();
    JailingTime::new(
        f[0].parse().unwrap(),
        f[1].parse().unwrap(),
        f[2].parse().unwrap(),
    )
}

fn fmt_time(t: &JailingTime) -> String {
    format!("{},{},{}", t.major, t.seconds, t.nanos)
}

fn fields(s: &str) -> BTreeMap<&str, &str> {
    s.split(';').map(|kv| kv.split_once('=').unwrap()).collect()
}

fn weights(s: &str) -> BTreeMap<Address, u64> {
    let s = s.trim_end_matches("/tree");
    if s == "-" {
        return BTreeMap::new();
    }
    s.split('+')
        .map(|row| {
            let (k, w) = row.split_once('*').unwrap();
            (key(k), w.parse().unwrap())
        })
        .collect()
}

fn votes(s: &str) -> BTreeMap<Address, JailingTime> {
    if s == "-" {
        return BTreeMap::new();
    }
    s.split('+')
        .map(|row| {
            let (k, t) = row.split_once('@').unwrap();
            (key(k), time(t))
        })
        .collect()
}

fn fmt_votes(v: &BTreeMap<Address, JailingTime>) -> String {
    let s: Vec<String> = v
        .iter()
        .map(|(k, t)| format!("{}@{}", fmt_key(k), fmt_time(t)))
        .collect();
    if s.is_empty() {
        "-".into()
    } else {
        s.join("+")
    }
}

type Pending = BTreeMap<Address, BTreeMap<Address, JailingTime>>;

/// Initial pending sets: listed sets plus `prefill*N` targets holding one vote of 0x11.
fn pending(s: &str) -> Pending {
    let mut out = Pending::new();
    if s == "-" {
        return out;
    }
    for part in s.split('|') {
        if let Some(n) = part.strip_prefix("prefill*") {
            for i in 0..n.parse::<u16>().unwrap() {
                out.insert(
                    prefill_key(i),
                    BTreeMap::from([([PREFILL_VOTER; 20], PREFILL_TIME)]),
                );
            }
        } else {
            let (k, v) = part.split_once(':').unwrap();
            out.insert(key(k), votes(v));
        }
    }
    out
}

/// emulate.py `fmt_pending`: untouched prefilled sets are counted, not listed.
fn fmt_pending(p: &Pending) -> String {
    let original = BTreeMap::from([([PREFILL_VOTER; 20], PREFILL_TIME)]);
    let mut rows = Vec::new();
    let mut kept = 0;
    for (k, v) in p {
        if k[0] == 0xf0 && *v == original {
            kept += 1;
            continue;
        }
        rows.push(format!("{}:{}", fmt_key(k), fmt_votes(v)));
    }
    if kept > 0 {
        rows.push(format!("prefill*{kept}"));
    }
    if rows.is_empty() {
        "-".into()
    } else {
        rows.join("|")
    }
}

#[test]
fn vote_tracker_vectors_match_the_model() {
    let rows: Vec<Vec<&str>> = VECTORS
        .lines()
        .skip(1)
        .map(|l| l.split('\t').collect())
        .collect();
    let mut state: Option<JailingState> = None;
    let mut counts: BTreeMap<&str, usize> = BTreeMap::new();
    let mut crossings = 0;
    let mut targets: BTreeMap<(&str, &str), BTreeSet<Address>> = BTreeMap::new();
    for col in &rows {
        targets
            .entry((col[0], col[1]))
            .or_default()
            .insert(key(fields(col[3])["target"]));
    }
    for col in &rows {
        let (kind, case, step, inputs, result, post) =
            (col[0], col[1], col[2], col[3], col[4], col[5]);
        *counts.entry(kind).or_default() += 1;
        let f = fields(inputs);
        if step == "0" {
            // Every target of the scenario has a validator record (+0xd0); nothing is exempt.
            let jail_votes = pending(f["pending"]);
            let mut records = targets[&(kind, case)].clone();
            records.extend(jail_votes.keys().copied());
            state = Some(JailingState {
                active_validators: records.into_iter().map(|t| (t, 0)).collect(),
                jail_votes,
                ..JailingState::default()
            });
        }
        let st = state.as_mut().unwrap();
        let (voter, target, until) = (key(f["voter"]), key(f["target"]), time(f["until"]));
        let w = weights(f["weights"]);
        let before = st.jail_votes.get(&target).cloned().unwrap_or_default();
        // jail_validator keeps max(existing, new); clear so the stored value is this step's median.
        st.jailed_validators.clear();
        st.jailed_until.clear();
        st.vote_to_jail(voter, target, until, Some(&w));
        let crossed = st.jailed_validators.contains(&target);
        let ctx = format!("{kind} {case}[{step}]");
        match (kind, result) {
            (_, "none") => assert!(!crossed, "{ctx}: model crossed"),
            ("tracker", r) => {
                let drained = r.strip_prefix("drain:").unwrap();
                assert!(crossed, "{ctx}: model did not cross");
                let mut expect = before.clone();
                expect.insert(voter, until);
                assert_eq!(fmt_votes(&expect), drained, "{ctx}: drained votes");
                crossings += 1;
            }
            ("body", r) => {
                let (k, t) = r.strip_prefix("jail:").unwrap().split_once('@').unwrap();
                assert!(crossed, "{ctx}: model did not jail");
                assert_eq!(key(k), target, "{ctx}");
                assert_eq!(
                    st.jailed_until.get(&target),
                    Some(&time(t)),
                    "{ctx}: median"
                );
                crossings += 1;
            }
            _ => panic!("{ctx}: unknown row"),
        }
        assert_eq!(fmt_pending(&st.jail_votes), post, "{ctx}: pending sets");
    }
    assert_eq!(counts.get("tracker"), Some(&91));
    assert_eq!(counts.get("body"), Some(&78));
    assert!(crossings > 40, "{crossings}");
}
