use node115_position_transition::{
    merge::Position,
    ring::{Entry, PositionRing},
};

fn entry(key: u64, size: i64) -> Entry {
    Entry {
        key,
        row: Position {
            header: [0; 16],
            size,
            adjustments: [0; 3],
            value: 30,
            tail: [1; 8],
        },
    }
}

#[test]
fn wrap_both_books_and_close_middle() {
    let mut dst =
        PositionRing::from_slots(vec![entry(u64::MAX, 0), entry(1, 5), entry(4, 3)], 1, 3).unwrap();
    let mut src =
        PositionRing::from_slots(vec![entry(4, -3), entry(u64::MAX, 2), entry(0, 7)], 2, 3)
            .unwrap();
    let mut count = 2;
    dst.merge_shared(&mut src, &mut count, |_, _| panic!());
    assert_eq!(dst.shape(), (3, 1, 3));
    assert_eq!(src.shape(), (3, 0, 1));
    assert_eq!(src.visits().copied().collect::<Vec<_>>(), [entry(0, 7)]);
    assert_eq!(
        dst.visits()
            .map(|e| (e.key, e.row.size, e.row.value))
            .collect::<Vec<_>>(),
        [(1, 5, 30), (4, 0, 0), (u64::MAX, 2, 60)]
    );
    assert_eq!(count, 2);
}

#[test]
fn marker_consumed_before_absence() {
    let mut item = entry(1, 1);
    item.row.header[..4].copy_from_slice(&2u32.to_le_bytes());
    let mut src = PositionRing::from_slots(vec![entry(2, 5), item], 1, 2).unwrap();
    assert_eq!(src.remove(1), None);
    assert_eq!(src.shape(), (2, 0, 1));
    assert_eq!(src.remove(1), None);
    assert_eq!(src.shape(), (2, 0, 1));
    assert_eq!(src.remove(2), Some(entry(2, 5).row));
    assert_eq!(src.shape(), (2, 1, 0));
}
