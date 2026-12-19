use super::*;
use risk::{Map, TokenBalance};
use std::collections::VecDeque;
use std::mem::{offset_of, size_of};

fn state(balances: Map<usize, TokenBalance>) -> SpotUserState {
    SpotUserState {
        balances,
        ..Default::default()
    }
}

fn entry(k: usize) -> (usize, TokenBalance) {
    (
        k,
        TokenBalance {
            total_wei: k as u64,
            hold_wei: u64::MAX,
            entry_ntl: 27,
        },
    )
}

#[test]
fn input_layout_and_absence() {
    assert_eq!(offset_of!(SpotUserState, balances), 0);
    assert_eq!(size_of::<(usize, TokenBalance)>(), 32);
    assert_eq!(offset_of!((usize, TokenBalance), 1), 8);
    assert_eq!(offset_of!(TokenBalance, total_wei), 0);
    for s in [
        SpotUserState::default(),
        state(Map::Large(Default::default())),
    ] {
        assert_eq!(totals([usize::MAX, 1], &s), [0, 0]);
    }
}

#[test]
fn wrapped_deque_returns_totals_even_if_hold_is_larger() {
    let mut ring = VecDeque::with_capacity(4);
    ring.extend((1..=4).map(entry));
    ring.pop_front();
    ring.push_back(entry(usize::MAX));
    assert!(!ring.as_slices().1.is_empty());
    let s = state(Map::Small(ring));
    assert_eq!(totals([usize::MAX, 2], &s), [u64::MAX, 2]);
    assert_eq!(totals([2, usize::MAX], &s), [2, u64::MAX]);
    assert_eq!(totals([3, 3], &s), [3, 3]);
    assert_eq!(totals([1, 4], &s), [0, 4]);
    assert_eq!(totals([4, 5], &s), [4, 0]);
}

#[test]
fn tree_handles_internal_and_leaf_entries_and_missing_neighbors() {
    let rows = (1..=400).map(|n| entry(2 * n)).chain([entry(usize::MAX)]);
    let s = state(Map::Large(rows.collect()));
    for i in 1..=400 {
        let key = 2 * i;
        assert_eq!(totals([key, key - 1], &s), [key as u64, 0]);
        assert_eq!(totals([key + 1, key], &s), [0, key as u64]);
    }
    assert_eq!(totals([usize::MAX, 2], &s), [u64::MAX, 2]);
}
