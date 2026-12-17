use node115_position_transition::{
    book::merge_occupied,
    merge::{Position, Saturation},
};

fn row(size: i64, marker: u8) -> Position {
    Position {
        header: [marker; 16],
        size,
        adjustments: [1, -1, 7],
        value: 11,
        tail: [marker; 8],
    }
}

#[test]
fn miss_and_zero_pairs_have_distinct_writeback() {
    let mut dst = row(0, 1);
    assert_eq!(merge_occupied(&mut dst, None, 8, |_| panic!()), None);
    assert_eq!(dst, row(0, 1));
    assert_eq!(
        merge_occupied(&mut dst, Some(&row(0, 0)), 8, |_| panic!()),
        None
    );
    assert_eq!(
        dst,
        Position {
            header: [0; 16],
            adjustments: [2, -2, 14],
            value: 0,
            ..row(0, 1)
        }
    );
}

#[test]
fn count_stores_follow_zero_crossings_only() {
    for (old, add, count, store) in [
        (0, -1, 0, Some(1)),
        (0, i64::MIN, u64::MAX, Some(u64::MAX)),
        (-9, 9, 3, Some(2)),
        (1, -1, 0, None),
        (1, -2, 1, None),
        (-1, 2, 0, None),
    ] {
        let mut dst = row(old, 1);
        assert_eq!(
            merge_occupied(&mut dst, Some(&row(add, 0)), count, |_| panic!()),
            store
        );
        assert_eq!(dst.size, old + add);
    }
}

#[test]
fn overflow_reports_precede_writeback() {
    let mut dst = row(i64::MAX, 1);
    let stopped = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        merge_occupied(&mut dst, Some(&row(1, 0)), 2, |_| panic!("stop"));
    }));
    assert!(stopped.is_err());
    assert_eq!(dst, row(i64::MAX, 1));
    let mut events = vec![];
    assert_eq!(
        merge_occupied(&mut dst, Some(&row(1, 0)), 2, |e| events.push(e)),
        None
    );
    assert_eq!(events, [Saturation::Size]);
    assert_eq!(dst.size, i64::MAX);
    assert_eq!(dst.value, 0);
}
