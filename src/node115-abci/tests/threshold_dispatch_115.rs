//! Vectors observed by executing the #115 threshold setters 0x54cf1b0 / 0x54cf3c0, their
//! dispatchers 0x54cae80 / 0x54ca6b0 and the recheck bodies they reach, and the caller clamp at
//! 0x538d337 / 0x5398157, in the offline interpreter
//! (research/work-items/RE-009-i3923-hash-signature-threshold-dispatch-115: cases.tsv rows for
//! cases 33..=80, clamp.tsv). Keys `[n; 32]` / `[n; 20]` and digests `[n; 32]` stand for the
//! packet's fixture ids `n`; both orders agree for the ids used here.
use std::collections::BTreeMap;

use node115_abci::checkpoint_replay_fixture::SupportContext;
use node115_abci::digest_vote_admission::{Candidate, HeightEntry};
use node115_abci::hash_signature_tracker::{HashSignatureTracker, clamp_quorum_fractions};

fn cand(long: &[u8], short: &[u8]) -> Candidate {
    Candidate {
        keys32: long.iter().map(|&k| [k; 32]).collect(),
        keys20: short.iter().map(|&k| [k; 20]).collect(),
    }
}

/// Stake 1 for each of keys 1..=3 (total 3) and validator set {1, 2, 3}. `stale` is the value
/// the tracker held before the setter ran; the recheck must not use it.
fn support(stale: f64) -> SupportContext {
    SupportContext {
        weights_32: (1..=3).map(|k| ([k; 32], 1)).collect(),
        fraction_20: stale,
        eligible_20: (1..=3).map(|k| [k; 20]).collect(),
        stored_total_20: 3,
    }
}

/// Cases 33..=80: height 7 pending; digest 11 has signers {1,2,3} and 20-byte keys `short`,
/// digest 12 has signers {1,2,3} and keys {1,2,3,4}. Watermark 7, empty schedule.
fn tracker(short: &[u8]) -> HashSignatureTracker {
    let mut t = HashSignatureTracker::new();
    t.max_watermark = 7;
    t.snapshot.insert(
        7,
        HeightEntry {
            selected: None,
            candidates: [
                ([11; 32], cand(&[1, 2, 3], short)),
                ([12; 32], cand(&[1, 2, 3], &[1, 2, 3, 4])),
            ]
            .into_iter()
            .collect(),
        },
    );
    t
}

#[test]
fn setter_stores_pair_and_rechecks_with_new_fraction() {
    // (case, new fraction, stale fraction, 20-byte keys of digest 11, selected digest)
    let rows: [(u32, f64, f64, &[u8], Option<u8>); 8] = [
        (38, 0.0, 2.0, &[1, 2, 9, 10], Some(11)),
        (42, -0.0, 2.0, &[9, 10], Some(11)),
        (52, 0.5, 2.0, &[1, 9, 10], Some(12)),
        (54, 0.5, 2.0, &[1, 2, 9, 10], Some(11)),
        (64, 1.0, 2.0, &[1, 2, 3, 9, 10], None),
        (68, 1.0 / 3.0, 2.0, &[1, 9, 10], Some(12)),
        (70, 1.0 / 3.0, 2.0, &[1, 2, 9, 10], Some(11)),
        (80, f64::NAN, 0.0, &[1, 2, 3, 9, 10], None),
    ];
    for (case, new, stale, short, want) in rows {
        let mut t = tracker(short);
        t.count_fraction = stale;
        t.second_fraction = -7.25;
        // These cases pass 0.0 as the second value (`prune_fraction` absent).
        let second = 0.0;
        let got = t.set_fractions_and_recheck(new, second, &support(stale), Some(7));
        assert_eq!(t.count_fraction.to_bits(), new.to_bits(), "case {case}");
        assert_eq!(t.second_fraction.to_bits(), second.to_bits(), "case {case}");
        assert_eq!(
            t.retained_heights(),
            BTreeMap::from([(7, want.map(|d| [d; 32]))]),
            "case {case}"
        );
        assert_eq!(
            got,
            if want.is_some() { vec![7] } else { vec![] },
            "case {case}"
        );
        assert_eq!(t.seal_marker, want.is_some(), "case {case}");
        if want.is_some() {
            assert!(t.pending_heights.contains(&7), "case {case}");
        }
    }
}

#[test]
fn caller_clamp_matches_115() {
    let inf = f64::INFINITY;
    // (xmm3, xmm1) -> (+0x38, +0x40), bit for bit, from clamp.tsv.
    let rows: [(f64, f64, f64, f64); 10] = [
        (0.0, -0.0, 0.0, -0.0),
        (-0.0, 0.25, -0.0, 0.25),
        (-1.5, 5e-324, 0.0, 5e-324),
        (0.25, 1e308, 0.25, 1e308),
        (0.69999, inf, 0.69999, 1.0),
        (0.70000001, -inf, 0.7, 1.0),
        (3.0, f64::NAN, 0.7, 1.0),
        (1e308, 0.7, 0.7, 0.7),
        (inf, -1.5, 1.0, -1.5),
        (f64::NAN, 1.0, 1.0, 1.0),
    ];
    for (x3, x1, f, s) in rows {
        let (gf, gs) = clamp_quorum_fractions(x3, x1);
        assert_eq!(
            (gf.to_bits(), gs.to_bits()),
            (f.to_bits(), s.to_bits()),
            "{x3:?} {x1:?}"
        );
    }
    assert_eq!(
        clamp_quorum_fractions(-inf, 0.0).0.to_bits(),
        1.0f64.to_bits()
    );
    assert_eq!(
        clamp_quorum_fractions(5e-324, 0.0).0.to_bits(),
        5e-324f64.to_bits()
    );
}
