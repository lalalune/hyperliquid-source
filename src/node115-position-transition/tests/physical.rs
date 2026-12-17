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
use node115_position_transition::{
    physical::Storage,
    tree::{Entry as Hit, search},
};

#[test]
fn close_before_promotion_then_insert_zero_and_negative() {
    let dst = PositionRing::from_slots((0..63).map(|i| entry(i * 2, 1)).collect(), 0, 63).unwrap();
    let src = PositionRing::from_slots(
        vec![entry(3, 0), entry(u64::MAX, -7), entry(0, -1), entry(1, 5)],
        2,
        4,
    )
    .unwrap();
    let Storage::Tree(image) = dst.combine_physical(src, 63, |_, _| panic!()).unwrap() else {
        panic!()
    };
    assert_eq!(&image[24..32], &66u64.to_le_bytes());
    assert_eq!(&image[32..40], &64u64.to_le_bytes());
    for (key, size) in [(0, 0i64), (1, 5), (3, 0), (u64::MAX, -7)] {
        let Some(Hit::Occupied { node, slot, .. }) = search(&image, 8, key) else {
            panic!()
        };
        let pos = node + slot * 64 + 16;
        assert_eq!(&image[pos..pos + 8], &size.to_le_bytes());
    }
}

#[test]
fn sixty_fourth_row_stays_in_ring() {
    let dst = PositionRing::from_slots((0..63).map(|i| entry(i, 0)).collect(), 0, 63).unwrap();
    let src = PositionRing::from_slots(vec![entry(63, -1)], 0, 1).unwrap();
    let Storage::Ring { rows, active } = dst.combine_physical(src, 0, |_, _| panic!()).unwrap()
    else {
        panic!()
    };
    assert_eq!(rows.shape().2, 64);
    assert_eq!(active, 1);
}
