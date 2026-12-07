use node115_execution_history_selection::{
    owner_history_difference, InvalidRing, OwnerHistoryError,
};
use std::collections::BTreeSet;

#[test]
fn wrapped_history_matches_independent_membership_and_exclusion() {
    for capacity in 1..=9 {
        let rows: Vec<[u8; 112]> = (0..capacity)
            .map(|i| {
                let mut row = [0xa5; 112];
                row[0x54..0x68].fill(0);
                row[0x67] = (i % 4) as u8;
                row
            })
            .collect();
        let mut excluded_key = [0; 20];
        excluded_key[19] = 1;
        let excluded = BTreeSet::from([excluded_key]);
        for head in 0..2 * capacity {
            for len in 0..=capacity {
                let expected = (0..len)
                    .map(|j| ((head + j) % capacity % 4) as u8)
                    .filter(|&n| n != 1)
                    .map(|n| {
                        let mut k = [0; 20];
                        k[19] = n;
                        k
                    })
                    .collect();
                assert_eq!(
                    owner_history_difference(&rows, head, len, &excluded).unwrap(),
                    expected
                );
            }
        }
    }
}

#[test]
fn observes_short_domain_and_excludes_only_complete_equal_keys() {
    let mut slots = [[0; 112]; 21];
    slots[1][0x54] = 1;
    slots[2][0x67] = 1;
    let excluded = BTreeSet::from([[0; 20]]);
    assert_eq!(
        owner_history_difference(&slots, 0, 20, &excluded)
            .unwrap()
            .len(),
        2
    );
    assert_eq!(
        owner_history_difference(&slots, 0, 21, &excluded),
        Err(OwnerHistoryError::LongSort)
    );
    assert_eq!(
        owner_history_difference(&slots, 42, 1, &excluded),
        Err(OwnerHistoryError::InvalidRing(
            InvalidRing::HeadOutsideSingleWrap
        ))
    );
    assert!(owner_history_difference(&[], usize::MAX, 0, &excluded)
        .unwrap()
        .is_empty());
}

#[test]
fn wrapped_partial_ring_selects_the_head_and_its_forward_neighbor() {
    let mut slots = [[0; 112]; 4];
    let keys = [[0x10; 20], [0x21; 20], [0x32; 20], [0x43; 20]];
    for (slot, key) in slots.iter_mut().zip(keys) {
        slot[0x54..0x68].copy_from_slice(&key);
    }

    let selected = owner_history_difference(&slots, 3, 2, &BTreeSet::new()).unwrap();
    assert_eq!(selected, BTreeSet::from([keys[3], keys[0]]));
}
