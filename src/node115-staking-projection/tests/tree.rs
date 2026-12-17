use node115_staking_projection::project_descriptor;

#[test]
fn empty_tree_ignores_unused_descriptor_words() {
    let mut d = [0xff; 72];
    assert!(project_descriptor(&d, |_| None).is_none());
    d[..8].copy_from_slice(&(1u64 << 63).to_le_bytes());
    d[8..16].fill(0);
    assert_eq!(project_descriptor(&d, |_| panic!()).unwrap().total, 0);
}

#[test]
fn tree_checks_storage_and_stops_at_remaining_count() {
    let mut d = [0; 72];
    d[7] = 128;
    d[8] = 1;
    d[24] = 1;
    let mut leaf = [0; 0x140];
    leaf[0x13e] = 2;
    leaf[8] = 7;
    leaf[16] = 9;
    assert!(project_descriptor(&d, |_| None).is_none());
    assert!(project_descriptor(&d, |_| Some(&leaf[..319])).is_none());
    assert_eq!(project_descriptor(&d, |_| Some(&leaf)).unwrap().total, 7);
    d[24] = 3;
    assert!(project_descriptor(&d, |_| Some(&leaf)).is_none());
    leaf[0x13e] = 12;
    assert!(project_descriptor(&d, |_| Some(&leaf)).is_none());
}
