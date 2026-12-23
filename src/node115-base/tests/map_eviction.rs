use node115_base::l1_map::L1Map;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::num::NonZeroU32;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::Arc;

fn key(i: u32) -> NonZeroU32 {
    NonZeroU32::new(i).unwrap()
}

// 0x4de3dc7..0x4de3dfe reads the OLD head, wraps head + 1 at capacity
// and removes one 16-byte row. A zero key in eax indicates absence.
#[test]
fn wrapped_ring_evicts_in_logical_order() {
    let mut rows = VecDeque::with_capacity(4);
    for i in 1..=4 {
        rows.push_back((key(i), u64::from(i)));
    }
    rows.drain(..3);
    rows.push_back((key(5), u64::MAX));
    rows.push_back((NonZeroU32::MAX, 0));
    assert_eq!(rows.as_slices().0.len(), 1);
    let mut map = L1Map::Small(rows);
    assert_eq!(map.pop_first(), Some((key(4), 4)));
    assert_eq!(map.iter().size_hint(), (2, Some(2)));
    assert_eq!(map.pop_first(), Some((key(5), u64::MAX)));
    assert_eq!(map.pop_first(), Some((NonZeroU32::MAX, 0)));
    assert_eq!(map.pop_first(), None);
    assert!(!map.is_large());
}

// 0x4de3d41 calls the tree pop before the unsigned < 32 test at 0x4de3d55.
// The result tag is not tested before demoting, even on an empty tree.
#[test]
fn post_pop_count_selects_storage_even_for_empty_tree() {
    for n in [0, 1, 31, 32, 33, 64, 65] {
        let rows = (1..=n).rev().map(|i| (key(i), u64::from(i) * 17));
        let mut tree = L1Map::Large(rows.collect());
        assert_eq!(tree.pop_first(), (n > 0).then_some((key(1), 17)));
        assert_eq!(tree.is_large(), n >= 33);
        assert_eq!(tree.len(), n.saturating_sub(1) as usize);
        assert!(
            tree.iter()
                .map(|(&k, &v)| (k, v))
                .eq((2..=n).map(|i| (key(i), u64::from(i) * 17)))
        );
    }
}

// 0x3ceb040 transfers the first owned set. A 65th insertion previously
// switched to tree storage, so both paths run while draining the history.
#[test]
fn history_transfers_sets_across_both_storage_transitions() {
    let mut map = L1Map::new();
    for i in (1..=65_u64).rev() {
        assert_eq!(map.insert(i, BTreeSet::from([[i as u8; 20]])), None);
    }
    for i in 1..=65_u64 {
        assert_eq!(map.is_large(), i <= 34);
        assert_eq!(map.pop_first(), Some((i, BTreeSet::from([[i as u8; 20]]))));
        assert_eq!(map.iter().count(), (65 - i) as usize);
    }
    assert!(map.is_empty());
}

// 0x4dc0a41 overwrites capacity, pointer, head and length after releasing
// the cache. A borrowed witness checks that no Arc survives the reset.
#[test]
fn cache_reset_releases_every_owner_and_discards_capacity() {
    let left = Arc::new([1_u8; 16]);
    let right = Arc::new([2_u8; 32]);
    for n in [4, 65] {
        let mut cache = L1Map::new();
        for i in 0..n {
            cache.insert(i as u64, (Arc::clone(&left), Arc::clone(&right)));
        }
        assert_eq!(cache.is_large(), n == 65);
        let first = cache.pop_first().unwrap();
        cache.clear();
        assert_eq!(first.0, 0);
        assert_eq!(Arc::strong_count(&left), 2);
        assert_eq!(Arc::strong_count(&right), 2);
        drop(first);
        assert_eq!(Arc::strong_count(&left), 1);
        assert_eq!(Arc::strong_count(&right), 1);
        assert!(matches!(&cache, L1Map::Small(rows) if rows.capacity() == 0 && rows.is_empty()));
    }
}

// 0x4dc0aa2 repeats the reset stores on unwind. The panicking payload
// exercises that Rust drop path without relying on a target runtime.
#[test]
fn interrupted_reset_still_installs_empty_ring() {
    struct Fault;
    impl Drop for Fault {
        fn drop(&mut self) {
            panic!("synthetic release failure");
        }
    }
    for mut cache in [
        L1Map::Small(VecDeque::from([(1_u64, Fault)])),
        L1Map::Large(BTreeMap::from([(1_u64, Fault)])),
    ] {
        assert!(catch_unwind(AssertUnwindSafe(|| cache.clear())).is_err());
        assert!(matches!(cache, L1Map::Small(rows) if rows.capacity() == 0 && rows.is_empty()));
    }
}
