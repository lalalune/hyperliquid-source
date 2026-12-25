//! Vectors observed by executing the #115 vote insert body 0x28aeac0 (its copy 0x28b2f10 gives the
//! same results) in the offline interpreter: vectors.tsv of
//! research/work-items/RE-009-i3923-vote-insert-emulation-115. The fixture ids `n` stand for the
//! keys `[n; 32]`, the addresses `[n; 20]` and the digests `[n; 32]`. This model does not keep
//! signatures, so the `id=signature` pairs are compared by id only.
use std::collections::BTreeMap;

use node115_abci::checkpoint_replay_fixture::{
    ACTION_TAG_ABCI_DIGEST_VOTE, ExternalDigestVote, SupportContext,
};
use node115_abci::digest_vote_admission::{Candidate, HeightEntry};
use node115_abci::hash_signature_tracker::HashSignatureTracker;

const VECTORS: &str =
    include_str!("../../../research/work-items/RE-009-i3923-vote-insert-emulation-115/vectors.tsv");

const BOUND: &str =
    include_str!("../../../research/work-items/RE-009-i3923-vote-insert-emulation-115/bound.tsv");

fn ids(text: &str) -> Vec<u8> {
    text.split(',')
        .filter(|t| !t.is_empty())
        .map(|t| t.split('=').next().unwrap().parse().unwrap())
        .collect()
}

fn optional(text: &str) -> Option<u8> {
    (text != "-").then(|| text.parse().unwrap())
}

/// `digest(keys|addresses)`
fn candidate(text: &str) -> ([u8; 32], Candidate) {
    let (digest, rest) = text.strip_suffix(')').unwrap().split_once('(').unwrap();
    let (long, short) = rest.split_once('|').unwrap();
    let candidate = Candidate {
        keys32: ids(long).into_iter().map(|k| [k; 32]).collect(),
        keys20: ids(short).into_iter().map(|k| [k; 20]).collect(),
    };
    ([digest.parse().unwrap(); 32], candidate)
}

/// `height:selected[candidate candidate];...`
fn heights(text: &str) -> BTreeMap<u64, HeightEntry> {
    text.split(';')
        .filter(|t| !t.is_empty())
        .map(|t| {
            let (height, rest) = t.split_once(':').unwrap();
            let (selected, rest) = rest.strip_suffix(']').unwrap().split_once('[').unwrap();
            let entry = HeightEntry {
                selected: optional(selected).map(|d| [d; 32]),
                candidates: rest
                    .split(' ')
                    .filter(|c| !c.is_empty())
                    .map(candidate)
                    .collect(),
            };
            (height.parse().unwrap(), entry)
        })
        .collect()
}

#[test]
fn record_vote_matches_the_115_insert_body() {
    let (mut rows, mut selected, mut unchanged, mut without_address) = (0, 0, 0, 0);
    for line in VECTORS.lines().skip(1) {
        let f: Vec<&str> = line.split('\t').collect();
        let [
            height,
            digest,
            key,
            address,
            _,
            fraction,
            vset,
            active,
            weights,
            _,
            before,
            after,
            returned,
        ] = f[..]
        else {
            panic!("bad row {line}")
        };
        let (vset, active) = (ids(vset), ids(active));
        let support = SupportContext {
            weights_32: weights
                .split(',')
                .filter(|t| !t.is_empty())
                .map(|t| {
                    let (k, w) = t.split_once('=').unwrap();
                    ([k.parse().unwrap(); 32], w.parse().unwrap())
                })
                .collect(),
            fraction_20: f64::from_bits(u64::from_str_radix(fraction, 16).unwrap()),
            eligible_20: vset.iter().map(|&k| [k; 20]).collect(),
            stored_total_20: vset.len() as u64,
        };
        let vote = ExternalDigestVote {
            action_tag: ACTION_TAG_ABCI_DIGEST_VOTE,
            height: height.parse().unwrap(),
            digest: [digest.parse().unwrap(); 32],
            voter_32: optional(key).map(|k| ([k; 32], active.contains(&k))),
            voter_20: optional(address).map(|k| ([k; 20], vset.contains(&k))),
        };
        let mut tracker = HashSignatureTracker::new();
        tracker.snapshot = heights(before);
        let result = tracker.record_vote(&vote, &support, None).unwrap();
        assert_eq!(tracker.snapshot, heights(after), "{line}");
        assert_eq!(result.selected_transition, returned != "-", "{line}");
        if returned != "-" {
            // The clone is taken at the crossing. When the key crosses, the address of the same
            // vote is stored only afterwards and is missing from it.
            let (digest, want) = candidate(returned);
            assert_eq!(digest, vote.digest);
            let mut got = tracker.snapshot[&vote.height].candidates[&digest].clone();
            if want != got {
                assert!(got.keys20.remove(&vote.voter_20.unwrap().0), "{line}");
                without_address += 1;
            }
            assert_eq!(got, want, "{line}");
        }
        rows += 1;
        selected += usize::from(returned != "-");
        unchanged += usize::from(before == after);
    }
    assert_eq!((rows, selected, unchanged), (388, 18, 113));
    assert!(without_address > 0);
}

/// The signer with id 1 already sits in `open` pending candidates (75 per height from 1000) and
/// in `selected` selected ones of `family`; the vote is for digest 11 at height 7. With both
/// signers at the bound, only the second may use the candidate that the first one created.
#[test]
fn open_vote_bound_matches_the_115_insert_body() {
    let mut outcomes = BTreeMap::new();
    for line in BOUND.lines().skip(1) {
        let f: Vec<&str> = line.split('\t').collect();
        let [family, open, selected, at_7, signers, stored] = f[..] else {
            panic!("bad row {line}")
        };
        let long = family == "long";
        let holding = |id: u8| Candidate {
            keys32: long.then_some([id; 32]).into_iter().collect(),
            keys20: (!long).then_some([id; 20]).into_iter().collect(),
        };
        let mut tracker = HashSignatureTracker::new();
        let open: u64 = open.parse().unwrap();
        for i in 0..open {
            let entry = tracker.snapshot.entry(1000 + i / 75).or_default();
            entry.candidates.insert([(i % 75) as u8; 32], holding(1));
        }
        for i in 0..selected.parse().unwrap() {
            let entry = tracker.snapshot.entry(5000 + i).or_default();
            entry.selected = Some([3; 32]);
            entry.candidates.insert([3; 32], holding(1));
        }
        if at_7 != "none" {
            let entry = tracker.snapshot.entry(7).or_default();
            entry.selected = (at_7 == "selected").then_some([11; 32]);
            entry.candidates.insert([11; 32], holding(2));
        }
        let vote = ExternalDigestVote {
            action_tag: ACTION_TAG_ABCI_DIGEST_VOTE,
            height: 7,
            digest: [11; 32],
            voter_32: signers.contains("long").then_some(([1; 32], true)),
            voter_20: signers.contains("short").then_some(([1; 20], true)),
        };
        let support = SupportContext {
            weights_32: (1..=3).map(|k| ([k; 32], 1)).collect(),
            fraction_20: 0.5,
            eligible_20: (1..=3).map(|k| [k; 20]).collect(),
            stored_total_20: 3,
        };
        tracker.record_vote(&vote, &support, None).unwrap();
        let candidate = tracker
            .snapshot
            .get(&7)
            .and_then(|e| e.candidates.get(&[11; 32]));
        let got = candidate.map_or((false, false), |c| {
            (c.keys32.contains(&[1; 32]), c.keys20.contains(&[1; 20]))
        });
        let want = (stored.contains("long"), stored.contains("short"));
        assert_eq!(got, want, "{line}");
        *outcomes.entry(stored).or_insert(0) += 1;
    }
    assert_eq!(
        outcomes,
        BTreeMap::from([("-", 8), ("long", 4), ("long+short", 1), ("short", 5)])
    );
}
