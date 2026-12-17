use node115_staking_projection::project_ring;

#[test]
fn wrapped_rows_exclude_spare_and_keep_metadata() {
    let slots = [2, u64::MAX, 5, 7].map(|v| {
        let mut raw = [0xab; 32];
        raw[24..].copy_from_slice(&v.to_le_bytes());
        raw
    });
    for head in [2, 6] {
        let record = project_ring(&slots, head, 3, [1; 20], [2; 20]).unwrap();
        assert_eq!(record.total, 14);
        assert_eq!(&record.to_bytes()[8..28], &[1; 20]);
        assert_eq!(&record.to_bytes()[28..], &[2; 20]);
    }
    assert_eq!(
        project_ring(&slots, 3, 3, [0; 20], [0; 20]).unwrap().total,
        u64::MAX
    );
}

#[test]
fn empty_ignores_head_and_invalid_extents_are_rejected() {
    let total = |slots: &[[u8; 32]], head, len| {
        project_ring(slots, head, len, [0; 20], [0; 20]).map(|r| r.total)
    };
    assert_eq!(total(&[], usize::MAX, 0), Some(0));
    assert_eq!(total(&[], 0, 1), None);
    assert_eq!(total(&[[0; 32]], 2, 1), None);
    assert_eq!(total(&[[0; 32]], 0, 2), None);
}
