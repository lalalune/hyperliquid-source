use node115_digest_reference_handoff::{timer::*, *};

#[test]
fn transition_uses_post_scan_count_then_reuses_allocation() {
    let mut pending = PendingStorage::Tree((0..33).map(|h| (h, Clock(20, h as u32, 0))).collect());
    let mut tracker = TrackerProjection::default();
    let mut pass = |state: &mut PendingStorage, second| {
        tracker
            .replay_pending(
                state,
                Clock(20, second, 0),
                0.,
                &Registry::new(),
                1,
                &Default::default(),
            )
            .unwrap();
    };
    pass(&mut pending, 0);
    assert!(matches!(&pending,PendingStorage::Tree(t) if t.len()==32));
    pass(&mut pending, 1);
    let PendingStorage::Ring { slots, head, len } = &pending else {
        panic!()
    };
    assert_eq!((*head, *len, slots.len()), (0, 31, 31));
    assert_eq!(slots[0][..8], 2u64.to_le_bytes());
    pass(&mut pending, 32);
    assert!(matches!(pending,PendingStorage::Ring{slots,head:0,len:0} if slots.len()==31));
}

#[test]
fn rejects_zero_date_before_transition() {
    let mut pending = PendingStorage::Tree([(3, Clock(20, 0, 0)), (9, Clock(0, 1, 0))].into());
    assert!(
        TrackerProjection::default()
            .replay_pending(
                &mut pending,
                Clock(20, 60, 0),
                0.,
                &Registry::new(),
                0,
                &Default::default()
            )
            .is_none()
    );
    assert!(matches!(pending,PendingStorage::Tree(t) if t.len()==2));
}
