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

#[test]
fn merge_again_after_promotion() {
    let rows = PositionRing::from_slots((0..64).map(|k| entry(k, 1)).collect(), 0, 64).unwrap();
    let first = Storage::Ring { rows, active: 64 }
        .combine_ring(
            PositionRing::from_slots(vec![entry(64, 1)], 0, 1).unwrap(),
            |_, _| panic!(),
        )
        .unwrap();
    let second = first
        .combine_ring(
            PositionRing::from_slots(vec![entry(11, -1), entry(65, 0)], 0, 2).unwrap(),
            |_, _| panic!(),
        )
        .unwrap();
    let Storage::Tree(image) = second else {
        panic!()
    };
    assert_eq!(&image[24..32], &66u64.to_le_bytes());
    assert_eq!(&image[32..40], &64u64.to_le_bytes());
}

#[test]
fn empty_source_does_not_demote() {
    let mut image = vec![0; 40];
    image[..8].copy_from_slice(&(1u64 << 63).to_le_bytes());
    let same = Storage::Tree(image.clone())
        .combine_ring(
            PositionRing::from_slots(vec![], 0, 0).unwrap(),
            |_, _| panic!(),
        )
        .unwrap();
    assert!(matches!(same, Storage::Tree(t) if t==image));
}

#[test]
fn source_keeps_nodes_until_demotion() {
    use node115_position_transition::{physical::MergeSource, tree::bulk_from_sorted};
    let rows = (0..64u64)
        .map(|key| {
            let mut row = [0; 64];
            row[16..24].copy_from_slice(&key.to_le_bytes());
            (key, row)
        })
        .collect::<Vec<_>>();
    let image = bulk_from_sorted(&rows, 900).unwrap();
    let mut source = MergeSource::try_from(Storage::Tree(image.clone())).unwrap();
    for key in (0..64).step_by(2) {
        assert_eq!(source.remove(key).unwrap().size, key as i64);
    }
    let MergeSource::Tree(t) = &source else {
        panic!()
    };
    assert_eq!(t.image().len(), image.len());
    assert_eq!(t.len(), 32);
    assert_eq!(t.image()[32..40], image[32..40]);
    assert!(source.remove(0).is_none());
    assert_eq!(source.remove(11).unwrap().size, 11);
    let MergeSource::Ring(r) = source else {
        panic!()
    };
    assert_eq!(r.shape(), (31, 0, 31));
    assert!(
        r.visits()
            .map(|e| e.row.size)
            .eq((1..64).step_by(2).filter(|&k| k != 11))
    );
}
