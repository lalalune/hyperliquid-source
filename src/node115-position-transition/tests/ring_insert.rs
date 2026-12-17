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
fn grow_then_shift_on_both_ties() {
    let mut r = PositionRing::from_slots(vec![entry(3, 3), entry(1, 1)], 1, 2).unwrap();
    assert_eq!(r.upsert(entry(2, -1)), Ok(None));
    assert_eq!(r.shape(), (4, 2, 3));
    assert_eq!(
        r.visits().copied().collect::<Vec<_>>(),
        [entry(1, 1), entry(2, -1), entry(3, 3)]
    );
}

#[test]
fn only_vacancy_promotes_at_64() {
    let mut r = PositionRing::from_slots((0..63).map(|k| entry(k, 1)).collect(), 0, 63).unwrap();
    assert_eq!(r.upsert(entry(63, 2)), Ok(None));
    assert_eq!(r.upsert(entry(63, 0)), Ok(Some(entry(63, 2).row)));
    assert_eq!(r.upsert(entry(64, 3)), Err(entry(64, 3)));
    assert_eq!(r.shape(), (126, 0, 64));
    assert_eq!(r.visits().last(), Some(&entry(63, 0)));
}
