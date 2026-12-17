use node115_wrapped_u64_search::{probe_physical, Record::Bytes56, Search};

#[test]
fn singleton_tail_reuses_pivot() {
    let mut calls = 0;
    let found = probe_physical(Bytes56, 33, 65, 2, u64::MAX, |offset| {
        assert_eq!(offset, 0);
        calls += 1;
        Some(7)
    });
    assert_eq!(calls, 1);
    assert_eq!(
        found,
        Some(Search {
            status: 1,
            index: 2
        })
    );
}

#[test]
fn invalid_geometry_and_missing_key() {
    for (cap, head, len) in [(0, 1, 0), (3, 6, 1), (3, 1, 4), (usize::MAX, 0, 1)] {
        assert_eq!(
            probe_physical(Bytes56, cap, head, len, 0, |_| panic!()),
            None
        );
    }
    let mut offsets = Vec::new();
    let found = probe_physical(Bytes56, 5, 5, 5, 2, |offset| {
        offsets.push(offset);
        (offset != 56).then_some(4)
    });
    assert_eq!(offsets, [112, 56]);
    assert_eq!(found, None);
}
