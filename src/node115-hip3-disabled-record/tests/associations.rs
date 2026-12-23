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

#[test]
fn oracle_keys_remain_distinct_after_wrapping() {
    use node115_hip3_disabled_record::encode_sub_deployer_key;
    let mut schema = [0; 112];
    schema[80] = 2;
    schema[96] = 1;
    schema[104] = 2;
    let mut storage = [0; 64];
    storage[0] = 9;
    storage[32] = 7;
    let mut keys = sub_deployers(&schema, &storage)
        .unwrap()
        .map(|r| encode_sub_deployer_key(r).unwrap());
    assert_eq!(
        keys.next().unwrap().as_bytes(),
        b"\x81\xa8hip3Star\xa9setOracle"
    );
    assert_eq!(keys.next().unwrap().as_bytes(), b"\xa9setOracle");
    assert_eq!(keys.next(), None);
}

#[test]
fn sub_deployer_address_tree_bounds() {
    use node115_hip3_disabled_record::write_sub_deployer_value;
    let mut row = [0xff; 32];
    row[8..16].fill(0);
    let mut bytes = Vec::new();
    write_sub_deployer_value(&row, |_| None, |s| bytes.extend_from_slice(s)).unwrap();
    assert_eq!(bytes, [0x90]);
    row[8] = 1;
    row[16..].fill(0);
    row[24] = 1;
    let mut node = [0; 232];
    node[230] = 1;
    for len in 0..232 {
        assert!(write_sub_deployer_value(&row, |_| Some(&node[..len]), |_| {}).is_none());
    }
    bytes.clear();
    write_sub_deployer_value(&row, |_| Some(&node), |s| bytes.extend_from_slice(s)).unwrap();
    assert_eq!(
        bytes,
        b"\x91\xd9\x2a0x0000000000000000000000000000000000000000"
    );
    row[28] = 1;
    assert!(write_sub_deployer_value(&row, |_| Some(&node), |_| {}).is_none());
}

#[test]
fn separate_tag_and_value_planes() {
    use node115_hip3_disabled_record::{Mode, write_sub_deployers};
    let mut schema = [0; 112];
    schema[87] = 128;
    schema[88] = 1;
    schema[104] = 1;
    let mut leaf = [0; 288];
    leaf[274] = 1;
    leaf[276] = 9;
    let mut out = Vec::new();
    write_sub_deployers(
        &schema,
        &[],
        Mode::Map,
        |_| Some(&leaf),
        |s| out.extend_from_slice(s),
    )
    .unwrap();
    assert_eq!(out, b"\xadsub_deployers\x91\x92\xa9setOracle\x90");
    leaf[276] = 23;
    assert!(write_sub_deployers(&schema, &[], Mode::Map, |_| Some(&leaf), |_| {}).is_none());
    assert!(write_sub_deployers(&schema, &[], Mode::Map, |_| Some(&leaf[..276]), |_| {}).is_none());
}
