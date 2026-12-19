//! Vectors observed by executing the #115 recheck bodies 0x5afa3b0 / 0x5afa5d0 with their
//! producers 0x5373e40 / 0x5374b70 in the offline interpreter
//! (research/work-items/RE-009-i3923-hash-signature-recheck-115, cases.tsv rows 0..=80).
//! Keys `[n; 32]` / `[n; 20]` and digests `[n; 32]` stand for the packet's fixture ids `n`;
//! both orders agree for the ids used here.
use std::collections::{BTreeMap, BTreeSet};

use node115_abci::checkpoint_replay_fixture::SupportContext;
use node115_abci::digest_vote_admission::{Candidate, HeightEntry};
use node115_abci::hash_signature_tracker::HashSignatureTracker;

fn cand(long: &[u8], short: &[u8]) -> Candidate {
    Candidate {
        keys32: long.iter().map(|&k| [k; 32]).collect(),
        keys20: short.iter().map(|&k| [k; 20]).collect(),
    }
}

/// Stake 1 for each of keys 1..=3 (total 3) and validator set {1, 2, 3}.
fn support(fraction: f64) -> SupportContext {
    SupportContext {
        weights_32: (1..=3).map(|k| ([k; 32], 1)).collect(),
        fraction_20: fraction,
        eligible_20: (1..=3).map(|k| [k; 20]).collect(),
        stored_total_20: 3,
    }
}

fn entry(selected: Option<u8>, cands: &[(u8, Candidate)]) -> HeightEntry {
    HeightEntry {
        selected: selected.map(|d| [d; 32]),
        candidates: cands.iter().map(|(d, c)| ([*d; 32], c.clone())).collect(),
    }
}

/// Cases 0..=31: height 5 (digest 1 fails the stake check, digest 2 passes both gates),
/// height 9 already selected, height 60_010 passes. Watermark 7, schedule {3}.
fn tracker() -> HashSignatureTracker {
    let mut t = HashSignatureTracker::new();
    t.max_watermark = 7;
    t.pending_heights.insert(3);
    t.snapshot.insert(5, entry(None, &[(1, cand(&[1], &[1])), (2, cand(&[1, 2, 3], &[1, 2]))]));
    t.snapshot.insert(9, entry(Some(4), &[(4, cand(&[1, 2, 3], &[1, 2, 3]))]));
    t.snapshot.insert(60_010, entry(None, &[(3, cand(&[1, 2, 3], &[2, 3]))]));
    t
}

#[test]
fn recheck_matches_115_recheck_bodies() {
    for (seal, sealed) in [(5, true), (9, false), (60_010, true), (4, false)] {
        let mut t = tracker();
        let rows = t.recheck_candidates_with_seal_target(&support(0.5), Some(seal));
        assert_eq!(rows, [5, 60_010]);
        // 60_010 prunes the height map below 10_010, including the selected height 9 and
        // the height 5 selected in the same pass ...
        assert_eq!(t.retained_heights(), BTreeMap::from([(60_010, Some([3; 32]))]));
        // ... but never the +0x60 schedule: 3 and 5 stay below the cutoff.
        assert_eq!(t.pending_heights, BTreeSet::from([3, 5, 60_010]));
        assert_eq!(t.max_watermark, 60_010);
        assert_eq!(t.seal_marker, sealed);
    }
}

/// Cases 33..=80: one pending height 7 with digest 11 (short keys 1..=overlap plus two
/// outsiders, or none) and digest 12 (short keys {1, 2, 3, 4}); both pass the stake check.
#[test]
fn recheck_count_gate_matches_115() {
    let third = 1.0 / 3.0;
    // (fraction, digest selected for overlap 0, 1, 2, 3), as executed.
    let table: [(f64, [Option<u8>; 4]); 6] = [
        (0.0, [Some(11); 4]),
        (-0.0, [Some(11); 4]),
        (0.5, [Some(12), Some(12), Some(11), Some(11)]),
        (1.0, [None; 4]),
        (third, [Some(12), Some(12), Some(11), Some(11)]),
        (f64::NAN, [None; 4]),
    ];
    for (fraction, want) in table {
        for (overlap, want) in want.into_iter().enumerate() {
            for extra in [0u8, 2] {
                let short: Vec<u8> = (1..=overlap as u8).chain((0..extra).map(|k| 9 + k)).collect();
                let mut t = HashSignatureTracker::new();
                t.snapshot.insert(
                    7,
                    entry(None, &[(11, cand(&[1, 2, 3], &short)), (12, cand(&[1, 2, 3], &[1, 2, 3, 4]))]),
                );
                let rows = t.recheck_candidates_with_seal_target(&support(fraction), Some(7));
                assert_eq!(t.selected_digest(7), want.map(|d| [d; 32]), "{fraction} {overlap} {extra}");
                assert_eq!(rows, if want.is_some() { vec![7] } else { vec![] });
                assert_eq!(t.seal_marker, want.is_some());
            }
        }
    }
}
