// SPDX-License-Identifier: MIT
// Compiled beside the patched refresh module by the offline replay.
mod refresh;
use refresh::{Dex, L1Map};
use std::collections::VecDeque;

fn dex(id: u64, count: usize, px: L1Map<u64, u64>) -> Dex {
    Dex {
        assets: vec![0; count],
        _p0: [0; 7],
        id,
        _p1: [0; 19],
        px,
        _p2: [0; 7],
    }
}

#[test]
fn wrapped_and_tree() {
    let mut q = VecDeque::with_capacity(4);
    q.extend([(0, 0), (1, 0), (2, 0), (20_001, 7)]);
    q.drain(..3);
    q.extend([(20_003, 9), (20_004, u64::MAX)]);
    assert!(!q.as_slices().1.is_empty());
    let tree = q.iter().copied().collect();
    for map in [L1Map::Small(q), L1Map::Large(tree)] {
        assert_eq!(dex(2, 6, map).prices(), [0, 7, 0, 9, u64::MAX, 0]);
    }
}

#[test]
fn checked_keys() {
    let last = u64::MAX / 10_000;
    let i = (u64::MAX % 10_000) as usize;
    let d = dex(last, i + 2, L1Map::new());
    assert_eq!(d.asset_key(i), u64::MAX);
    assert!(std::panic::catch_unwind(|| d.prices()).is_err());
    assert!(dex(last + 1, 0, L1Map::new()).prices().is_empty());
    assert!(std::panic::catch_unwind(|| dex(last + 1, 1, L1Map::new()).prices()).is_err());
}
