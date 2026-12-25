use node115_risk_spot_balance_guards::selection::{guarded_tree, TreeRows};

#[test]
fn borrowed_iteration_guard_and_error() {
    let mut first = [0; 20];
    first[3] = 99;
    let mut second = [0; 20];
    second[19] = 7;
    second[3] = 21;
    for count in [0, 1, 11, 12, 256] {
        for error in [None, Some(0x14), Some(0xf1)] {
            let mut tree = TreeRows::new();
            for i in (0..count).rev() {
                tree.insert([i as u8; 20], [123, if i == 0 { u64::MAX } else { 1 }]);
            }
            let ptr = tree.values().next().map(std::ptr::from_ref);
            let expected = tree.clone();
            let mut reports = vec![];
            let result = guarded_tree(
                &[[0; 15]],
                &[first, second],
                0,
                7,
                |keys| {
                    assert_eq!(keys.tokens, [99, 21]);
                    tree
                },
                |kind| reports.push(kind),
                |user, token, total| {
                    assert_eq!((user[0], user[19], token), (50, 21, 21));
                    assert_eq!(total, if count == 0 { 0 } else { u64::MAX });
                    error.map_or(Ok(567), Err)
                },
            );
            assert_eq!(reports, vec![0; count.max(1) - 1]);
            if let Ok(rows) = &result {
                assert_eq!(rows.values().next().map(std::ptr::from_ref), ptr);
            }
            assert_eq!(result, error.map_or(Ok(expected), Err));
        }
    }
}
