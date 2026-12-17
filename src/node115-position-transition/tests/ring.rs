use node115_position_transition::{
    merge::Position,
    ring::{Entry, PositionRing},
};

fn entry(n: u8) -> Entry {
    Entry {
        key: u64::MAX - n as u64,
        row: Position {
            header: [n; 16],
            size: -(n as i64),
            adjustments: [1, 2, 3],
            value: 9,
            tail: [n; 8],
        },
    }
}

#[test]
fn split_before_marker() {
    let mut stop = entry(7);
    stop.row.header[..4].copy_from_slice(&2u32.to_le_bytes());
    let ring =
        PositionRing::from_slots(vec![entry(2), stop, entry(8), entry(9), entry(1)], 4, 4).unwrap();
    let copy = ring.snapshot();
    assert_eq!(copy.shape(), (4, 0, 4));
    for r in [&ring, &copy] {
        assert_eq!(
            r.visits().copied().collect::<Vec<_>>(),
            [entry(1), entry(2)]
        );
    }
}

#[test]
fn dimensions() {
    assert!(PositionRing::from_slots(vec![], 0, 1).is_none());
    assert!(PositionRing::from_slots(vec![entry(0)], 1, 0).is_none());
    assert_eq!(
        PositionRing::from_slots(vec![], 0, 0)
            .unwrap()
            .snapshot()
            .shape(),
        (0, 0, 0)
    );
}
