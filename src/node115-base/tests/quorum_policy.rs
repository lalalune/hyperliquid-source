//! #115 checked-fold cases from the weighted comparison and selected-key packets.
use node115_base::l1_map::L1Map;
use node115_base::quorum_policy::selected_weight_exceeds_two_thirds;
use std::collections::{BTreeSet, VecDeque};

type Key = [u8; 20];

fn key(last: u8) -> Key {
    let mut k = [0; 20];
    k[19] = last;
    k
}

#[test]
fn strict_wide_comparison_and_both_overflow_paths() {
    let third = u64::MAX / 3;
    for (first, second, selected, expected) in [
        (0, 0, vec![], false),
        (2, 1, vec![1], false),
        (3, 1, vec![1], true),
        (third * 2, third, vec![1], false),
        (third * 2 + 1, third - 1, vec![1, 3], true),
        (u64::MAX, 0, vec![1, 2], true),
        (u64::MAX, 1, vec![1, 2], false),
        (u64::MAX, 1, vec![1], false),
        (1, 7, vec![0, 2, 3], true),
        (1, 7, vec![0, 3], false),
    ] {
        let keys = selected.into_iter().map(key).collect();
        let rows = [(key(1), first), (key(2), second)];
        for map in [
            L1Map::Small(rows.into_iter().collect()),
            L1Map::Large(rows.into_iter().collect()),
        ] {
            assert_eq!(selected_weight_exceeds_two_thirds(&map, &keys), expected);
        }
    }
    assert!(!selected_weight_exceeds_two_thirds(
        &L1Map::new(),
        &BTreeSet::new()
    ));
}

#[test]
fn wrapped_lookup_and_multilevel_tree_agree_across_quorum_boundary() {
    let mut deque = VecDeque::with_capacity(63);
    deque.extend((0..31).map(|_| (key(0), 0)));
    deque.extend((1..=32).map(|i| (key(i * 2), 1)));
    deque.drain(..31);
    deque.extend((33..=63).map(|i| (key(i * 2), 1)));
    assert_eq!(deque.as_slices().1.len(), 31);
    let tree = L1Map::Large(deque.iter().copied().collect());
    let ring = L1Map::Small(deque);
    assert!(ring.iter().eq(tree.iter()));
    for n in 0..=127 {
        let keys = (0..=n).map(key).collect();
        for map in [&tree, &ring] {
            assert_eq!(selected_weight_exceeds_two_thirds(map, &keys), n >= 86);
        }
    }
    assert!(!ring.is_large());
    assert!(tree.is_large());
}
