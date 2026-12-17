use node115_certificate_caller::RetainedRow;

fn put(b: &mut [u8], at: usize, x: u64) {
    b[at..at + 8].copy_from_slice(&x.to_le_bytes());
}

#[test]
fn ordered_parent_timeout_and_child_qc_pages() {
    let mut b = [0; 872];
    for (at, x) in [
        (40, 1 << 63),
        (48, 100),
        (56, 1),
        (64, 11),
        (144, 1 << 63),
        (152, 400),
        (168, 1),
        (184, (1 << 63) + 1),
        (392, 1),
        (400, 600),
        (416, (1 << 63) + 1),
        (768, 1 << 63),
        (776, 500),
        (792, 0),
    ] {
        put(&mut b, at, x);
    }
    let mut root = [0; 0x460];
    root[0x3fe] = 1;
    put(&mut root, 0x400, 200);
    put(&mut root, 0x408, 300);
    let mut left = [0; 0x400];
    put(&mut left, 0, 100);
    left[0x3fe] = 5;
    let mut right = left;
    right[0x3fc] = 1;
    let mut timeout = [0; 0x458];
    timeout[0x456] = 1;
    let project = |owner: &[u8; 872], root: &[u8], right: &[u8]| {
        RetainedRow {
            owner,
            descriptor: &[0; 50],
        }
        .block_storage(
            &[
                (100, root),
                (200, &left[..]),
                (300, right),
                (400, &timeout[..]),
                (500, &[0; 0x400][..]),
            ]
            .into(),
        )
    };
    assert_eq!(
        project(&b, &root, &right).unwrap(),
        [
            (200, 1024),
            (300, 1024),
            (100, 1120),
            (400, 1112),
            (600, 32),
            (500, 1024)
        ]
    );
    assert_eq!(project(&b, &root[..0x40f], &right), None);
    let mut invalid = right;
    invalid[0x3fc] = 0;
    assert_eq!(project(&b, &root, &invalid), None);
    invalid = right;
    invalid[0] ^= 1;
    assert_eq!(project(&b, &root, &invalid), None);
    let mut corrupt = root;
    put(&mut corrupt, 0x408, 100);
    assert_eq!(project(&b, &corrupt, &right), None);
    put(&mut b, 776, 100);
    assert_eq!(project(&b, &root, &right), None);
}
