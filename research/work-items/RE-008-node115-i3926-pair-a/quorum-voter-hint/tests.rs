// SPDX-License-Identifier: MIT
use base::{Address, L1Map};
use std::collections::{BTreeSet, VecDeque};
use vote_quorum_probe::{keep_fi3, Sig};

fn row(i: u16) -> (Address, Sig) {
    let mut key = [0; 20];
    key[18..].copy_from_slice(&i.to_be_bytes());
    (Address(key), Sig { r: [0; 4], s: [0; 4], v: i.into() })
}

fn check(map: L1Map<Address, Sig>, n: u16) {
    assert_eq!(std::mem::size_of::<(Address, Sig)>(), 96);
    let mut iter = map.iter();
    for i in 0..n {
        let left = usize::from(n - i);
        assert_eq!(iter.size_hint(), (left, Some(left)));
        let (address, sig) = iter.next().unwrap();
        assert_eq!(*address, row(i).0);
        assert_eq!(sig.v, u64::from(i));
    }
    assert!(iter.next().is_none());
    assert_eq!(iter.size_hint(), (0, Some(0)));
    let keys: BTreeSet<_> = (0..n).map(|i| row(i).0).collect();
    assert_eq!(keep_fi3(&map), keys);
}

#[test]
fn split_ring_and_tree() {
    for n in [5, 0, 1, 2, 4, 11, 12, 20, 21, 64] {
        let mut ring = VecDeque::with_capacity(64);
        for _ in 0..63 {
            ring.push_back(row(0));
        }
        ring.extend((0..n.min(1)).map(row));
        ring.drain(..63);
        ring.extend((1..n).map(row));
        if n >= 2 {
            assert_eq!(ring.as_slices().0.len(), 1);
        }
        check(L1Map::Small(ring), n);
        check(L1Map::Large((0..n).map(row).collect()), n);
    }
    check(L1Map::Large((0..513).map(row).collect()), 513);
}
