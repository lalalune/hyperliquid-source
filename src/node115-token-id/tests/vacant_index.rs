#[path = "../src/vacant_index.rs"]
mod vacant_index;
use vacant_index::{insert, Vacant};
use std::collections::{btree_map::Entry, BTreeMap, VecDeque};

fn key(n: u128) -> [u8; 16] { n.to_be_bytes() }

#[test]
fn every_wrapped_insertion_position_preserves_neighbors_and_value() {
    let mut wrapped = 0;
    for capacity in 1..=24 {
        for head in 0..capacity {
            for len in 0..=capacity {
                for index in 0..=len {
                    for value in [0, 99_998, u32::MAX as u64 + 1, u64::MAX] {
                        let mut rows = VecDeque::with_capacity(capacity);
                        for _ in 0..capacity { rows.push_back((key(0), 0)); }
                        for _ in 0..head {
                            let row = rows.pop_front().unwrap();
                            rows.push_back(row);
                        }
                        rows.truncate(len);
                        // Rewrite logical keys while preserving the physical shape.
                        for (n, row) in rows.iter_mut().enumerate() { *row = (key(n as u128 * 2 + 2), n as u64); }
                        if !rows.as_slices().1.is_empty() { wrapped += 1; }
                        let mut expected: Vec<_> = rows.iter().copied().collect();
                        let id = key(index as u128 * 2 + 1);
                        expected.insert(index, (id, value));
                        let occupied = insert(Vacant::Ring { rows: &mut rows, index, key: id }, value);
                        assert_eq!(*occupied.value(), value);
                        drop(occupied);
                        assert_eq!(rows.iter().copied().collect::<Vec<_>>(), expected);
                    }
                }
            }
        }
    }
    assert!(wrapped > 1000, "controls must exercise actual wrapped storage");
}

#[test]
fn tree_empty_leaf_and_split_paths_keep_all_16_key_bytes_and_64_value_bits() {
    let mut rows = BTreeMap::new();
    let mut expected = BTreeMap::new();
    for n in (0..512u128).rev() {
        let id = key((n << 96) | (n * 257));
        let value = u64::MAX - n as u64;
        let Entry::Vacant(entry) = rows.entry(id) else { panic!("fixture duplicate") };
        let occupied = insert(Vacant::Tree(entry), value);
        assert_eq!(*occupied.value(), value);
        drop(occupied);
        expected.insert(id, value);
        assert_eq!(rows, expected);
    }
    let before = rows.clone();
    assert!(matches!(rows.entry(key(0)), Entry::Occupied(_)));
    assert_eq!(rows, before);
}

#[test]
fn invalid_ring_position_panics_without_mutating_rows() {
    for index in [2, usize::MAX] {
        let mut rows = VecDeque::from([(key(2), 7)]);
        let before = rows.clone();
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            insert(Vacant::Ring { rows: &mut rows, index, key: key(1) }, 9);
        }));
        assert!(result.is_err());
        assert_eq!(rows, before);
    }
}
