use node115_hip3_disabled_record::{Mode, sub_deployers, write_asset_caps};

#[test]
fn reject_before_output() {
    for (capacity, head, len) in [
        (2u64, 0u64, 3u64),
        (2, 4, 1),
        (3, 0, 1),
        (u64::MAX, 0, 1),
        (1 << 63, 0, 1),
    ] {
        let mut schema = [0; 0x50];
        for (i, w) in [capacity, 8, head, len].iter().enumerate() {
            schema[48 + i * 8..56 + i * 8].copy_from_slice(&w.to_le_bytes());
        }
        assert_eq!(
            write_asset_caps(&schema, &[0; 32], Mode::Map, |_| panic!()),
            None
        );
    }
    assert!(sub_deployers(&[0; 111], &[]).is_none());
}

#[test]
fn absent_root_ignores_stale_length() {
    let mut schema = [0; 112];
    schema[87] = 128;
    schema[104] = 7;
    assert_eq!(sub_deployers(&schema, &[]).unwrap().count(), 0);
    schema[88] = 8;
    assert!(sub_deployers(&schema, &[]).is_none());
}
