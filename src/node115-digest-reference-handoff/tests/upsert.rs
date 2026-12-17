use node115_digest_reference_handoff::{timer::*, *};

#[test]
fn replacement_defers_extraction_then_promotion_and_demotion_preserve_it() {
    let mut map = PendingStorage::Ring {
        slots: vec![],
        head: 0,
        len: 0,
    };
    for h in (0..64).rev() {
        assert_eq!(map.upsert(h, Clock(20, 0, 0)), Some(None));
    }
    assert_eq!(map.upsert(7, Clock(20, 5, 0)), Some(Some(Clock(20, 0, 0))));
    assert!(matches!(map, PendingStorage::Ring { len: 64, .. }));
    assert_eq!(map.upsert(u64::MAX, Clock(20, 0, 0)), Some(None));
    assert!(matches!(&map,PendingStorage::Tree(t) if t.len()==65));
    let digest = [9; 32];
    let mut tracker = TrackerProjection::default();
    tracker.heights.insert(
        7,
        HeightEntry {
            selected: Some(digest),
            candidates: [(digest, [[2; 32]].into())].into(),
        },
    );
    let registry = [(4, [([2; 32], [3; 20])].into())].into();
    let mut pass = |map: &mut PendingStorage, s| {
        tracker
            .replay_pending(
                map,
                Clock(20, s, 0),
                0.,
                &registry,
                4,
                &[(7, digest)].into(),
            )
            .unwrap()
    };
    assert!(pass(&mut map, 4).sink_pairs.is_empty());
    assert!(matches!(
        map,
        PendingStorage::Ring {
            len: 1,
            head: 0,
            ..
        }
    ));
    assert_eq!(pass(&mut map, 5).sink_pairs[0].0, 7);
}

#[test]
fn invalid_clock_or_descriptor_does_not_convert() {
    let mut map = PendingStorage::Tree([(7, Clock(20, 0, 0))].into());
    assert_eq!(map.upsert(8, Clock(0, 0, 0)), None);
    assert!(matches!(map, PendingStorage::Tree(_)));
    let mut bad = PendingStorage::Ring {
        slots: vec![],
        head: 0,
        len: 1,
    };
    assert_eq!(bad.upsert(1, Clock(20, 0, 0)), None);
}
