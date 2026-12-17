use node115_digest_reference_handoff::{timer::*, *};

#[test]
fn reread_delay_and_membership_on_next_scan() {
    let mut tracker = TrackerProjection::default();
    let mut pending = [(7, Clock(20, 0, 0)), (9, Clock(20, 1, 0))].into();
    for h in [7, 9] {
        let digest = [h as u8; 32];
        tracker.heights.insert(
            h,
            HeightEntry {
                selected: Some(digest),
                candidates: [(digest, [[1; 32]].into())].into(),
            },
        );
    }
    let old = [(2, [([1; 32], [3; 20])].into())].into();
    let new = [(4, [([1; 32], [5; 20])].into())].into();
    let now = Clock(20, 60, 0);
    let history = [(7, [7; 32]), (9, [0; 32])].into();
    let first = tracker
        .replay_pending_tree(&mut pending, now, 60., &old, 2, &history)
        .unwrap();
    assert_eq!(first.sink_pairs, [(7, [7; 32])]);
    assert!(!first.has_mismatch());
    assert_eq!(pending.len(), 1);
    let next = tracker
        .replay_pending_tree(&mut pending, now, f64::NAN, &new, 4, &history)
        .unwrap();
    assert_eq!(next.sink_pairs, [(9, [9; 32])]);
    assert!(next.has_mismatch());
    assert!(pending.is_empty());
}

#[test]
fn invalid_insertion_preserves_queue_and_pending() {
    let mut tracker = TrackerProjection::default();
    tracker.ready.push(ReferenceRow {
        height: 1,
        digest: [2; 32],
        members: [[3; 20]].into(),
    });
    let now = Clock(20, 0, 0);
    let mut pending = std::collections::BTreeMap::from([(1, now), (2, Clock(0, 0, 0))]);
    let before = (pending.clone(), tracker.ready.clone());
    assert_eq!(
        tracker.replay_pending_tree(
            &mut pending,
            now,
            0.,
            &Registry::new(),
            0,
            &Default::default()
        ),
        None
    );
    assert_eq!((pending, tracker.ready), before);
}
