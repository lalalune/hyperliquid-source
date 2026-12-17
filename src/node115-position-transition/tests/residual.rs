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
use node115_position_transition::CombinedRows;

#[test]
fn shared_close_then_residuals_cross_threshold() {
    let mut slots: Vec<_> = (0..63).map(|i| entry(i * 2, 1)).collect();
    slots.rotate_right(30);
    let dst = PositionRing::from_slots(slots, 30, 63).unwrap();
    let src = PositionRing::from_slots(
        vec![entry(3, 0), entry(u64::MAX, -7), entry(0, -1), entry(1, 5)],
        2,
        4,
    )
    .unwrap();
    let (CombinedRows::Tree(t), count) = dst.combine_rings(src, 63, |_, _| panic!()) else {
        panic!()
    };
    assert_eq!(count, 64);
    assert_eq!(t.len(), 66);
    assert_eq!(t[&0].size, 0);
    assert_eq!(t[&1], entry(1, 5).row);
    assert_eq!(t[&3], entry(3, 0).row);
    assert_eq!(t[&u64::MAX], entry(u64::MAX, -7).row);
}

#[test]
fn last_ring_slot_is_still_a_ring() {
    let dst = PositionRing::from_slots((0..63).map(|k| entry(k, 0)).collect(), 0, 63).unwrap();
    let src = PositionRing::from_slots(vec![entry(100, -1)], 0, 1).unwrap();
    let (CombinedRows::Ring(r), count) = dst.combine_rings(src, u64::MAX, |_, _| panic!()) else {
        panic!()
    };
    assert_eq!(count, u64::MAX);
    assert_eq!(r.shape(), (126, 0, 64));
    assert_eq!(r.visits().last(), Some(&entry(100, -1)));
}
