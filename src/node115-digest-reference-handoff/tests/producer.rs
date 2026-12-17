use node115_digest_reference_handoff::{timer::*, *};

fn row(key: u64, tag: u64) -> [u8; 104] {
    let mut bytes = [0; 104];
    bytes[..8].copy_from_slice(&key.to_le_bytes());
    bytes[8..16].copy_from_slice(&tag.to_le_bytes());
    bytes
}

#[test]
fn split_prunes_selected_history_before_extraction_but_preserves_equal_key() {
    let mut state = PendingProducer {
        pending: PendingStorage::Tree(Default::default()),
        watermark: u64::MAX,
        match_word: 0xaabb,
    };
    let mut tracker = TrackerProjection::default();
    for h in [4, 5, 50005] {
        let d = [h as u8; 32];
        tracker.heights.insert(
            h,
            HeightEntry {
                selected: Some(d),
                candidates: [(d, [[1; 32]].into())].into(),
            },
        );
    }
    let now = Clock(20, 1, 0);
    let rows = [
        row(5, 0),
        row(4, 0),
        row(50005, 0),
        row(9, 0x8000000000000001),
        row(u64::MAX, 0),
    ];
    assert_eq!(state.apply_rows(&mut tracker, 5, now, &rows), Some(3));
    assert_eq!(state.match_word, 1);
    assert_eq!(state.watermark, u64::MAX);
    assert!(matches!(state.pending, PendingStorage::Ring { len: 3, .. }));
    let result = tracker
        .replay_pending(
            &mut state.pending,
            now,
            0.,
            &[(1, [([1; 32], [2; 20])].into())].into(),
            1,
            &[(5, [0; 32])].into(),
        )
        .unwrap();
    assert_eq!(
        result.sink_pairs,
        [(5, [5; 32]), (50005, [50005u64 as u8; 32])]
    );
    assert_eq!(result.comparisons.len(), 1);
    assert_eq!(result.comparisons[0].comparison, Comparison::Mismatch);
}

#[test]
fn stop_precedes_clock_use_and_rejected_input_preserves_fields() {
    let mut state = PendingProducer {
        pending: PendingStorage::Tree(Default::default()),
        watermark: 9,
        match_word: 0x101,
    };
    let mut tracker = TrackerProjection::default();
    let bad = Clock(0, 0, 0);
    assert_eq!(
        state.apply_rows(&mut tracker, 50, bad, &[row(50, 0x8000000000000001)]),
        Some(0)
    );
    assert_eq!(state.apply_rows(&mut tracker, 50, bad, &[row(50, 0)]), None);
    assert_eq!((state.watermark, state.match_word), (9, 0x101));
}
