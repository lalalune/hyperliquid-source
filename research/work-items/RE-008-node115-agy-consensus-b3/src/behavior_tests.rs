// MIT License. Behavioral unit tests for RE-008-node115-agy-consensus-b3 (0x595c600 Tracker::max_rounds).
#![forbid(unsafe_code)]
use std::collections::{BTreeMap, VecDeque};
use l1::L1Map;

#[repr(C)]
struct Tracker {
    map_a: L1Map<u64, [u64; 7]>,
    pad: u64,
    map_b: L1Map<u64, [u64; 3]>,
}

impl Tracker {
    fn max_rounds(&self) -> (u64, u64) {
        let b = self.map_b.iter().map(|(k, _)| k).max().copied().unwrap_or(0);
        let a = self.map_a.iter().map(|(k, _)| k).max().copied().unwrap_or(0);
        (b, a)
    }
}

#[test]
fn test_595c600_empty_and_small_wrapped_ring() {
    let empty = Tracker {
        map_a: L1Map::Small(VecDeque::new()),
        pad: 0,
        map_b: L1Map::Large(BTreeMap::new()),
    };
    assert_eq!(empty.max_rounds(), (0, 0));

    let mut vd_a = VecDeque::with_capacity(4);
    for k in [10u64, 42, 7] {
        vd_a.push_back((k, [k; 7]));
    }
    vd_a.pop_front();
    vd_a.push_back((99, [99; 7]));

    let mut vd_b = VecDeque::with_capacity(4);
    for k in [5u64, 300, 12] {
        vd_b.push_back((k, [k; 3]));
    }
    vd_b.pop_front();
    vd_b.push_back((250, [250; 3]));

    let t = Tracker { map_a: L1Map::Small(vd_a), pad: 7, map_b: L1Map::Small(vd_b) };
    assert_eq!(t.max_rounds(), (300, 99));
}

#[test]
fn test_595c600_large_btrees_and_mixed() {
    let mut bt_a = BTreeMap::new();
    for k in [1u64, 500, 1234, 77] {
        bt_a.insert(k, [k; 7]);
    }
    let mut bt_b = BTreeMap::new();
    for k in [9u64, 8888, 42] {
        bt_b.insert(k, [k; 3]);
    }
    let t = Tracker { map_a: L1Map::Large(bt_a), pad: 0, map_b: L1Map::Large(bt_b) };
    assert_eq!(t.max_rounds(), (8888, 1234));
}
