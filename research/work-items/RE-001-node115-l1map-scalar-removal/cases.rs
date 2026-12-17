#![forbid(unsafe_code)]
use node115_base::l1_map::L1Map;
use std::collections::{BTreeMap, VecDeque};

type Map = L1Map<u64, u64>;

fn pairs(n: u64) -> BTreeMap<u64, u64> {
    (0..n).map(|k| (k, u64::MAX - k)).collect()
}

fn check(map: &Map, expected: &BTreeMap<u64, u64>) {
    assert!(map.iter().eq(expected.iter()));
}

#[test]
fn just_above_and_below_the_tree_cutoff() {
    let mut expected = pairs(33);
    let mut map = Map::Large(expected.clone());
    assert_eq!(map.remove(&16), expected.remove(&16));
    assert!(matches!(map, Map::Large(_)));
    check(&map, &expected);
    assert_eq!(map.remove(&0), Some(u64::MAX));
    expected.remove(&0);
    let Map::Small(ring) = &map else {
        panic!("31 remaining rows should demote")
    };
    assert!(ring.as_slices().1.is_empty());
    check(&map, &expected);
}

#[test]
fn tree_miss_still_rechecks_the_count() {
    for n in [0, 1, 31, 32, 33] {
        let expected = pairs(n);
        let mut map = Map::Large(expected.clone());
        assert_eq!(map.remove(&u64::MAX), None);
        assert_eq!(matches!(map, Map::Small(_)), n < 32);
        check(&map, &expected);
    }
}

#[test]
fn wrapped_hits_on_either_side_and_miss() {
    let mut rows = VecDeque::with_capacity(16);
    for k in 0..12 {
        rows.push_back((k, k + 1));
    }
    rows.drain(..10);
    for k in 12..22 {
        rows.push_back((k, k + 1));
    }
    assert_eq!(rows.as_slices().0.len(), 6);
    assert_eq!(rows.as_slices().1.len(), 6);
    for key in [0, 10, 11, 15, 16, 20, 21, u64::MAX] {
        let mut map = Map::Small(rows.clone());
        let mut expected = rows.iter().copied().collect::<BTreeMap<_, _>>();
        assert_eq!(map.remove(&key), expected.remove(&key));
        assert!(matches!(map, Map::Small(_)));
        check(&map, &expected);
    }
}

#[test]
fn preserve_unsigned_order_and_distinguish_zero_from_absent() {
    let mut map = Map::default();
    let high = 1 << 63;
    for key in [high, high - 1, 0, u64::MAX] {
        map.insert(key, key ^ u64::MAX);
    }
    assert_eq!(map.remove(&u64::MAX), Some(0));
    assert_eq!(map.remove(&u64::MAX), None);
    assert_eq!(map.remove(&high), Some(high - 1));
    assert_eq!(map.remove(&0), Some(u64::MAX));
    assert_eq!(map.remove(&(high - 1)), Some(high));
    assert_eq!(map.remove(&0), None);
}

#[test]
fn round_trip_through_both_representations() {
    let mut expected = pairs(65);
    let mut map = Map::default();
    for (&k, &v) in expected.iter().rev() {
        assert_eq!(map.insert(k, v), None);
    }
    assert!(matches!(map, Map::Large(_)));
    for k in (0..65).map(|i| i * 23 % 65) {
        assert_eq!(map.remove(&k), expected.remove(&k));
        assert_eq!(matches!(map, Map::Large(_)), expected.len() >= 32);
        assert_eq!(map.remove(&k), None);
        check(&map, &expected);
    }
}

#[test]
fn peer_preserves_all_value_bits() {
    let mut map = L1Map::<u64, i64>::Large((0..32).map(|k| (k, -(k as i64))).collect());
    map.insert(0, i64::MIN);
    assert_eq!(map.remove(&0), Some(i64::MIN));
    assert!(matches!(map, L1Map::Small(_)));
    assert_eq!(map.remove(&31), Some(-31));
    assert_eq!(map.remove(&0), None);
}
