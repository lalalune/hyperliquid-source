use node115_digest_support_gate::supports;
use node115_digest_vote_admission::{
    Admission::*,
    support::{Payload, SupportMap},
    tracker::*,
};
use std::collections::{BTreeMap, BTreeSet};

fn vote(byte: u8) -> Vote {
    Vote {
        height: 5,
        digest: [9; 32],
        long: Some(([1; 32], true)),
        short: Some(([2; 20], true)),
        payload: Payload([byte; 72]),
    }
}

#[test]
fn snapshot_precedes_later_writes() {
    for (fraction, calls, short) in [(0., 2, false), (0.5, 4, true)] {
        let mut h = History::new();
        let mut seen = Vec::new();
        let update = record(&mut h, vote(7), |c| {
            seen.push((c.keys32.len(), c.keys20.len()));
            supports(
                &BTreeMap::from([([1; 32], 1)]),
                &c.keys32,
                fraction,
                &BTreeSet::from([[2; 20]]),
                1,
                &c.keys20,
            )
        });
        assert_eq!(seen, &[(0, 0), (1, 0), (1, 0), (1, 1)][..calls]);
        assert_eq!(
            update.admissions,
            [Some(AdmitNew { count: 0 }), Some(ExistingCandidate)]
        );
        let (digest, image) = update.selection.unwrap();
        assert_eq!(digest, [9; 32]);
        assert_eq!(image.members().keys20.contains(&[2; 20]), short);
        assert_eq!(h[&5].selected, Some(digest));
        assert!(
            h[&5].candidates[&digest]
                .members()
                .keys20
                .contains(&[2; 20])
        );
        assert!(record(&mut h, vote(8), |_| panic!()).selection.is_none());
        let live = &h[&5].candidates[&digest];
        let SupportMap::Flat(long) = &live.long else {
            panic!()
        };
        let SupportMap::Flat(short) = &live.short else {
            panic!()
        };
        assert_eq!(long[0].value, Payload([8; 72]));
        assert_eq!(short[0].value, Payload([8; 72]));
        let SupportMap::Flat(saved) = image.long else {
            panic!()
        };
        assert_eq!(saved[0].value, Payload([7; 72]));
        let before = h.clone();
        let mut bad = vote(10);
        bad.digest[31] ^= 1;
        assert_eq!(
            record(&mut h, bad, |_| panic!()).admissions,
            [Some(ConflictingSelection); 2]
        );
        assert_eq!(h, before);
    }
}

#[test]
fn first_write_changes_second_capacity_decision() {
    let mut h = History::new();
    for i in 0..2200 {
        let mut support = Support::default();
        support.short.insert([2; 20], Payload([3; 72]));
        h.entry(100 + i)
            .or_default()
            .candidates
            .insert([4; 32], support);
    }
    let mut denied = vote(1);
    denied.long.as_mut().unwrap().1 = false;
    assert_eq!(
        record(&mut h, denied, |_| panic!()).admissions,
        [Some(NotEligible), Some(AtCapacity { count: 2200 })]
    );
    assert!(!h.contains_key(&5));
    assert_eq!(
        record(&mut h, vote(2), |_| false).admissions,
        [Some(AdmitNew { count: 0 }), Some(ExistingCandidate)]
    );
    assert_eq!(h[&5].candidates[&[9; 32]].members().keys20.len(), 1);
    let mut calls = 0;
    let result = record(&mut h, vote(3), |_| {
        calls += 1;
        true
    });
    assert_eq!(calls, 2);
    assert!(result.selection.is_none());
    assert_eq!(h[&5].selected, None);
}
