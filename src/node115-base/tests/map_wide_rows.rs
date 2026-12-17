//! Entry switches observed at 0x4dc29d0, 0x2db0e70, 0x4dca370 and 0x4dc50c0.
use node115_base::l1_map::{Entry, L1Map};
use std::collections::{BTreeMap, VecDeque};
use std::mem::size_of;

#[test]
fn compact_248_byte_rows_keep_the_64_and_32_boundaries() {
    type Value = [u64; 30];
    assert_eq!(size_of::<(u8, Value)>(), 248);
    let mut map = L1Map::new();
    for i in 0..64u8 {
        map.insert(i, [u64::from(i); 30]);
    }
    assert!(!map.is_large());
    assert_eq!(map.insert(1, [3; 30]), Some([1; 30]));
    assert!(!map.is_large());
    map.insert(64, [64; 30]);
    assert!(map.is_large());
    for i in 32..=64 {
        let Entry::Occupied(slot) = map.entry(i) else {
            panic!("lost a key during promotion")
        };
        slot.remove_entry();
    }
    let Entry::Occupied(slot) = map.entry(31) else {
        panic!("missing last tree key")
    };
    slot.remove_entry();
    assert!(map.is_large());
    assert_eq!(map.entry(1).or_default(), &[3; 30]);
    assert!(!map.is_large());
}

#[test]
fn sole_key_promotes_on_first_miss_and_stays_in_a_one_row_tree() {
    type Value = [u64; 34];
    assert_eq!(size_of::<((), Value)>(), 272);
    let mut map = L1Map::<(), Value>::new();
    assert!(!map.is_large());
    assert!(matches!(map.entry(()), Entry::Vacant(_)));
    assert!(map.is_large());
    map.insert((), [7; 34]);
    assert_eq!(map.insert((), [9; 34]), Some([7; 34]));
    assert!(map.is_large());
    let mut ring = L1Map::Small(VecDeque::from([((), [3u64; 34])]));
    assert_eq!(ring.insert((), [2; 34]), Some([3; 34]));
    assert!(!ring.is_large());
}

#[test]
fn wide_ring_hit_stays_in_place_and_a_miss_preserves_both_segments() {
    type Value = [u64; 76];
    assert_eq!(size_of::<(u64, Value)>(), 616);
    let mut ring = VecDeque::with_capacity(4);
    ring.extend((0u64..4).map(|i| (i, [i; 76])));
    ring.pop_front();
    ring.push_back((5, [5; 76]));
    assert!(!ring.as_slices().1.is_empty());
    let mut map = L1Map::Small(ring);
    assert_eq!(map.insert(5, [6; 76]), Some([5; 76]));
    assert!(!map.is_large());
    assert_eq!(map.insert(4, [4; 76]), None);
    assert_eq!(
        map,
        L1Map::Large(BTreeMap::from([
            (1, [1; 76]),
            (2, [2; 76]),
            (3, [3; 76]),
            (4, [4; 76]),
            (5, [6; 76])
        ]))
    );
    let Entry::Occupied(slot) = map.entry(4) else {
        panic!("missing inserted key")
    };
    assert_eq!(slot.remove_entry(), (4, [4; 76]));
    assert!(map.is_large());
}
