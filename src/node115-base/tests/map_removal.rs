//! Occupied pair removal at 0x2424fb0 and 0x4da86a0..0x4da8d3b in node #115.
use node115_base::l1_map::{Entry, L1Map, OccupiedEntry};
use std::collections::{BTreeMap, VecDeque};
use std::fmt::Debug;

fn check<K: Ord + Copy + Debug, V: Copy + Debug + Eq>(pair: fn(u8) -> (K, V)) {
    // Both directions of the shorter-side shift, including the tie.
    for size in [1usize, 2, 31, 32, 63, 64] {
        let ordered: Vec<_> = (0..size as u8).map(pair).collect();
        for split in 0..size {
            for idx in 0..size {
                let mut candidate = VecDeque::with_capacity(size);
                candidate.extend((0..split).map(|_| pair(255)));
                candidate.extend(ordered[..size - split].iter().copied());
                candidate.drain(..split);
                candidate.extend(ordered[size - split..].iter().copied());
                assert_eq!(candidate.as_slices().1.len(), split);
                let removed = OccupiedEntry::Small {
                    map: &mut candidate,
                    idx,
                }
                .remove_entry();
                assert_eq!(removed, ordered[idx]);
                assert!(
                    candidate
                        .iter()
                        .eq(ordered[..idx].iter().chain(&ordered[idx + 1..]))
                );
            }
        }
    }
    // Force removals from both ends and the interior, down through root collapse.
    let mut tree: BTreeMap<_, _> = (0..=254).map(pair).collect();
    for step in 0..255u16 {
        let i = (step * 128 % 255) as u8;
        let (key, _) = pair(i);
        let std::collections::btree_map::Entry::Occupied(entry) = tree.entry(key) else {
            panic!("removed a different key");
        };
        assert_eq!(OccupiedEntry::Large(entry).remove_entry(), pair(i));
        assert_eq!(tree.len(), 254 - step as usize);
        assert!(!tree.contains_key(&key));
    }
    let mut map = L1Map::Small((0..64).map(pair).collect());
    for i in (0..64).rev() {
        let Entry::Occupied(entry) = map.entry(pair(i).0) else {
            panic!("lost a key")
        };
        assert_eq!(entry.remove_entry(), pair(i));
    }
}

#[test]
fn recovered_pair_layouts() {
    check(|i| (u64::from(i), [!i; 21]));
    check(|i| ([i; 20], u64::from(!i)));
    check(|i| ((u64::from(i), u32::from(!i)), u64::from(i) << 56));
    check(|i| ([i; 4], (u64::from(!i), i & 1 != 0)));
    check(|i| ([u32::from(i)], (u64::from(!i), i & 1 != 0)));
}

#[test]
#[should_panic(expected = "occupied entry index")]
fn invalid_index() {
    let mut rows = VecDeque::from([(0u64, [1u8; 21])]);
    OccupiedEntry::Small {
        map: &mut rows,
        idx: 1,
    }
    .remove_entry();
}
