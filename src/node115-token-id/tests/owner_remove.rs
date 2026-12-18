#[path = "../src/owner_lookup.rs"]
mod owner_lookup;
#[path = "../src/owner_remove.rs"]
mod owner_remove;
use owner_lookup::{OwnerEntry, OwnerLookup};
use std::collections::{BTreeMap, VecDeque};
fn entry(i: usize) -> OwnerEntry { (format!("n{i:04}"), std::array::from_fn(|j| (i + j) as u8)) }
fn rows(m: &OwnerLookup) -> Vec<OwnerEntry> {
    match m { OwnerLookup::Ring(v) => v.iter().cloned().collect(),
              OwnerLookup::Tree(v) => v.iter().map(|(k,v)| (k.clone(), *v)).collect() }
}
#[test]
fn wrapped_ring_removes_each_position_and_preserves_neighbors() {
    let mut wrapped = 0;
    for capacity in 1..=24 {
        for head in 0..capacity {
            for len in 0..=capacity {
                let mut ring = VecDeque::with_capacity(capacity);
                for i in 0..capacity { ring.push_back(entry(i)); }
                for _ in 0..head { let x = ring.pop_front().unwrap(); ring.push_back(x); }
                ring.truncate(len);
                for (i, e) in ring.iter_mut().enumerate() { *e = entry(i); }
                if !ring.as_slices().1.is_empty() { wrapped += 1; }
                for index in 0..=len {
                    // Rebuild the physical layout: VecDeque::clone may normalize it.
                    let mut physical = VecDeque::with_capacity(capacity);
                    for i in 0..capacity { physical.push_back(entry(i)); }
                    for _ in 0..head { let x = physical.pop_front().unwrap(); physical.push_back(x); }
                    physical.truncate(len);
                    for (i, e) in physical.iter_mut().enumerate() { *e = entry(i); }
                    assert_eq!(physical.as_slices().1.len(), ring.as_slices().1.len());
                    let mut map = OwnerLookup::Ring(physical);
                    let mut expected: Vec<_> = ring.iter().cloned().collect();
                    let removed = if index < len { Some(expected.remove(index).1) } else { None };
                    assert_eq!(map.remove_owner(&entry(index).0), removed);
                    assert_eq!(rows(&map), expected);
                    assert!(matches!(map, OwnerLookup::Ring(_)));
                }
            }
        }
    }
    assert!(wrapped > 1000);
}
#[test]
fn tree_downgrade_is_post_removal_and_applies_on_misses() {
    for len in [0, 1, 30, 31, 32, 33, 64, 256] {
        for index in 0..=len {
            let mut expected: BTreeMap<_,_> = (0..len).map(entry).collect();
            let mut map = OwnerLookup::Tree(expected.clone());
            let removed = expected.remove(&entry(index).0);
            assert_eq!(map.remove_owner(&entry(index).0), removed);
            assert_eq!(matches!(map, OwnerLookup::Ring(_)), expected.len() < 32);
            assert_eq!(rows(&map), expected.into_iter().collect::<Vec<_>>());
            if let OwnerLookup::Ring(ring) = map { assert!(ring.as_slices().1.is_empty()); }
        }
    }
}
#[test]
fn exact_names_and_every_owner_byte_survive() {
    let names = ["", "A", "AA", "a", "a\0", "a\0b", "é", "雪"];
    for tree in [false, true] {
        for (index, name) in names.iter().enumerate() {
            for byte in 0..20 {
                let mut owner = [0u8;20]; owner[byte] = 0xff;
                let entries: Vec<_> = names.iter().enumerate().map(|(i,n)| (n.to_string(), if i==index {owner} else {[0x55;20]})).collect();
                let mut map = if tree {OwnerLookup::Tree(entries.iter().cloned().collect())}
                    else {OwnerLookup::Ring(entries.iter().cloned().collect())};
                assert_eq!(map.remove_owner(&name.to_string()), Some(owner));
                assert_eq!(map.remove_owner(&name.to_string()), None);
                assert_eq!(rows(&map), entries.into_iter().filter(|(n,_)| n!=name).collect::<Vec<_>>());
            }
        }
    }
}
