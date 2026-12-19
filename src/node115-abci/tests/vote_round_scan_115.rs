//! Replays every row of research/work-items/RE-009-i3923-vote-round-quorum-scan-115/vectors.tsv:
//! inputs and the result observed by executing #115 `0x36879a0` in the offline interpreter.
//! Fixture ids map to the packet's exact bytes (`key32`, `addr20`, `digest` of the recheck packet's
//! verify.py), so the BTreeMap orders here are the target's map orders.
use std::collections::{BTreeMap, BTreeSet};

use node115_abci::digest_vote_admission::{Candidate, HeightEntry};
use node115_abci::vote_rounds::decide_pending_rounds;

fn key32(n: u8) -> [u8; 32] {
    let mut k = [0u8; 32];
    k[0] = 0x40 + n;
    for j in 0..31u32 {
        k[1 + j as usize] = ((n as u32 * 17 + j * 11 + 3) & 0xff) as u8;
    }
    k
}

fn addr20(n: u8) -> [u8; 20] {
    let mut k = [0u8; 20];
    k[0] = 0x10 + n;
    k[1] = 0xa0;
    for j in 0..18u32 {
        k[2 + j as usize] = ((n as u32 * 13 + j * 29) & 0xff) as u8;
    }
    k
}

fn digest(n: u8) -> [u8; 32] {
    let mut d = [0u8; 32];
    for j in 0..32u32 {
        d[j as usize] = ((0x31 * j + 7 * n as u32 + 5) & 0xff) as u8;
    }
    d
}

/// A decided round's value in the fixtures holds filler bytes, not a fixture digest.
const DECIDED_BEFORE: [u8; 32] = [0xee; 32];

fn ids(s: &str) -> Vec<u8> {
    if s.is_empty() {
        Vec::new()
    } else {
        s.split(',').map(|v| v.parse().unwrap()).collect()
    }
}

struct Row {
    case: String,
    fraction: f64,
    validators: BTreeSet<[u8; 20]>,
    weights: BTreeMap<[u8; 32], u64>,
    rounds: BTreeMap<u64, HeightEntry<Candidate>>,
    decided: Vec<(u64, u8, Vec<u8>, Vec<u8>)>,
}

fn parse(line: &str) -> Row {
    let f: Vec<&str> = line.split('\t').collect();
    assert_eq!(f.len(), 6, "{line}");
    let weights = if f[3].is_empty() {
        BTreeMap::new()
    } else {
        f[3].split(',')
            .map(|kv| {
                let (k, w) = kv.split_once(':').unwrap();
                (key32(k.parse().unwrap()), w.parse().unwrap())
            })
            .collect()
    };
    let mut rounds = BTreeMap::new();
    if f[4] != "-" {
        for r in f[4].split('|') {
            let mut p = r.splitn(3, ':');
            let key: u64 = p.next().unwrap().parse().unwrap();
            let open = p.next().unwrap() == "1";
            let mut candidates = BTreeMap::new();
            for c in p.next().unwrap().split(';').filter(|c| !c.is_empty()) {
                let mut q = c.split('/');
                let d: u8 = q.next().unwrap().parse().unwrap();
                let keys32 = ids(q.next().unwrap()).into_iter().map(key32).collect();
                let keys20 = ids(q.next().unwrap()).into_iter().map(addr20).collect();
                candidates.insert(digest(d), Candidate { keys32, keys20 });
            }
            let selected = if open { None } else { Some(DECIDED_BEFORE) };
            rounds.insert(
                key,
                HeightEntry {
                    selected,
                    candidates,
                },
            );
        }
    }
    let decided = if f[5] == "-" {
        Vec::new()
    } else {
        f[5].split('|')
            .map(|d| {
                let p: Vec<&str> = d.split(':').collect();
                (
                    p[0].parse().unwrap(),
                    p[1].parse().unwrap(),
                    ids(p[2]),
                    ids(p[3]),
                )
            })
            .collect()
    };
    Row {
        case: f[0].to_string(),
        fraction: f64::from_bits(u64::from_str_radix(f[1], 16).unwrap()),
        validators: ids(f[2]).into_iter().map(addr20).collect(),
        weights,
        rounds,
        decided,
    }
}

fn rows() -> Vec<Row> {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../research/work-items/RE-009-i3923-vote-round-quorum-scan-115/vectors.tsv"
    );
    let text = std::fs::read_to_string(path).expect("vectors.tsv");
    text.lines().skip(1).map(parse).collect()
}

#[test]
fn decide_pending_rounds_matches_115_scan() {
    let rows = rows();
    assert_eq!(rows.len(), 460);
    let mut decisions = 0;
    for mut row in rows {
        let before = row.rounds.clone();
        let got =
            decide_pending_rounds(&mut row.rounds, &row.weights, row.fraction, &row.validators);
        let want: Vec<_> = row
            .decided
            .iter()
            .map(|(k, d, k32, a20)| {
                (
                    *k,
                    digest(*d),
                    k32.iter().copied().map(key32).collect::<BTreeSet<_>>(),
                    a20.iter().copied().map(addr20).collect::<BTreeSet<_>>(),
                )
            })
            .collect();
        let got_t: Vec<_> = got
            .iter()
            .map(|d| (d.round, d.digest, d.keys32.clone(), d.keys20.clone()))
            .collect();
        assert_eq!(got_t, want, "case {}", row.case);
        // Decided rounds now carry the digest; every other round is unchanged.
        for (k, entry) in &row.rounds {
            match want.iter().find(|w| w.0 == *k) {
                Some(w) => assert_eq!(entry.selected, Some(w.1), "case {} round {k}", row.case),
                None => assert_eq!(entry, &before[k], "case {} round {k}", row.case),
            }
        }
        decisions += want.len();
    }
    assert!(decisions > 200, "{decisions}");
}

#[test]
fn zero_fraction_either_sign_bypasses_count_gate() {
    let mut rounds = BTreeMap::from([(
        1u64,
        HeightEntry {
            selected: None,
            candidates: BTreeMap::from([(
                digest(3),
                Candidate {
                    keys32: BTreeSet::from([key32(1)]),
                    keys20: BTreeSet::new(),
                },
            )]),
        },
    )]);
    let weights = BTreeMap::from([(key32(1), 1)]);
    for f in [0.0, -0.0] {
        let mut r = rounds.clone();
        assert_eq!(
            decide_pending_rounds(&mut r, &weights, f, &BTreeSet::from([addr20(1)])).len(),
            1
        );
    }
    assert!(
        decide_pending_rounds(
            &mut rounds,
            &weights,
            f64::NAN,
            &BTreeSet::from([addr20(1)])
        )
        .is_empty()
    );
}
