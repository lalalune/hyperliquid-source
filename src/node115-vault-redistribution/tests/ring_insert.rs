#[path = "../ring.rs"]
mod ring;
use ring::{insert_spare, InsertStop};

#[test]
fn every_small_ring_matches_snapshot_insertion_and_physical_writes() {
    let mut cases = 0;
    for cap in 1..=32 {
        for original_head in 0..cap {
            for original_len in 0..cap {
                for index in 0..=original_len {
                    let mut slots: Vec<[u8; 32]> = (0..cap)
                        .map(|slot| std::array::from_fn(|byte| (slot * 37 + byte * 11) as u8))
                        .collect();
                    let before = slots.clone();
                    let mut expected_live: Vec<_> = (0..original_len)
                        .map(|i| before[(original_head + i) % cap])
                        .collect();
                    let row = std::array::from_fn(|byte| (255 - byte * 3) as u8);
                    expected_live.insert(index, row);
                    // Independent snapshot oracle: no in-place directional copying.
                    let expected_head = if index <= original_len / 2 {
                        (original_head + cap - 1) % cap
                    } else {
                        original_head
                    };
                    let mut expected_slots = before;
                    for (logical, value) in expected_live.iter().enumerate() {
                        expected_slots[(expected_head + logical) % cap] = *value;
                    }
                    let (mut head, mut len) = (original_head, original_len);
                    let result = insert_spare(&mut slots, &mut head, &mut len, index, row).unwrap();
                    assert_eq!(
                        (head, len, result),
                        (
                            expected_head,
                            original_len + 1,
                            (expected_head + index) % cap
                        )
                    );
                    assert_eq!(
                        slots, expected_slots,
                        "cap={cap}, head={original_head}, len={original_len}, index={index}"
                    );
                    cases += 1;
                }
            }
        }
    }
    assert_eq!(cases, 145112);
}

#[test]
fn stops_preserve_all_storage_and_metadata() {
    for (cap, initial_head, initial_len, index, expected) in [
        (0, 0, 0, 0, InsertStop::NeedsGrowth),
        (0, 0, 0, 1, InsertStop::IndexOutOfBounds),
        (0, 1, 0, 0, InsertStop::InvalidLayout),
        (4, 4, 1, 0, InsertStop::InvalidLayout),
        (4, 0, 5, 0, InsertStop::InvalidLayout),
        (4, 3, 4, 5, InsertStop::IndexOutOfBounds),
        (4, 3, 4, 4, InsertStop::NeedsGrowth),
        (4, 3, 2, 3, InsertStop::IndexOutOfBounds),
    ] {
        let mut slots = vec![[0xa5; 32]; cap];
        let before = slots.clone();
        let (mut head, mut len) = (initial_head, initial_len);
        assert_eq!(
            insert_spare(&mut slots, &mut head, &mut len, index, [1; 32]),
            Err(expected)
        );
        assert_eq!((slots, head, len), (before, initial_head, initial_len));
    }
}
