#[path = "../src/owner_lookup.rs"]
mod owner_lookup;
use owner_lookup::{search_owner, OwnerLookup};
use std::collections::{BTreeMap, VecDeque};

#[test]
fn all_small_ring_shapes_match_sorted_name_search() {
    let mut wrapped = 0;
    for capacity in 1..=24 {
        for head in 0..capacity {
            for len in 0..=capacity {
                let mut rows = VecDeque::with_capacity(capacity);
                for i in 0..capacity { rows.push_back((format!("{:03}", i * 2), [i as u8; 20])); }
                rows.rotate_left(head);
                for (i, row) in rows.iter_mut().enumerate() { *row = (format!("{:03}", i * 2), [i as u8; 20]); }
                rows.truncate(len);
                wrapped += usize::from(!rows.as_slices().1.is_empty());
                let lookup = OwnerLookup::Ring(rows.clone());
                for key in (0..=capacity * 2).map(|i| format!("{i:03}")) {
                    let expected = rows.iter().position(|r| r.0 == key);
                    let insertion = rows.iter().take_while(|r| r.0 < key).count();
                    assert_eq!(search_owner(&rows, &key), expected.ok_or(insertion));
                    assert_eq!(lookup.get(&key), expected.map(|i| &rows[i].1));
                }
            }
        }
    }
    assert!(wrapped > 1000, "must exercise physical wrap, not just rotations of keys");
}

#[test]
fn tree_levels_and_exact_name_bytes() {
    for count in [0, 1, 11, 12, 31, 32, 127, 256] {
        let mut expected: BTreeMap<String, [u8; 20]> = (0..count)
            .map(|i| (format!("key{i:03}"), std::array::from_fn(|j| (i + j) as u8))).collect();
        for (i, name) in ["", "HYPE", "HYPE\0", "HYP", "HYPEa", "hype", "é", "e\u{301}"].into_iter().enumerate() {
            expected.insert(name.into(), [i as u8; 20]);
        }
        let ring = OwnerLookup::Ring(expected.iter().map(|(k,v)| (k.clone(),*v)).collect());
        let tree = OwnerLookup::Tree(expected.clone());
        for (key, owner) in &expected {
            assert_eq!(ring.get(key), Some(owner));
            assert_eq!(tree.get(key), Some(owner));
            // Every byte in the returned 20-byte value matters to the caller.
            for i in 0..20 {
                let mut wrong = *owner; wrong[i] ^= 1;
                assert_ne!(tree.get(key), Some(&wrong));
            }
        }
        for miss in ["HYPE\0x", "HyPe", "key999", "éx", "\0"] {
            assert_eq!(ring.get(&miss.into()), None);
            assert_eq!(tree.get(&miss.into()), None);
        }
    }
    assert!(OwnerLookup::Tree(BTreeMap::new()).get(&String::new()).is_none());
}

#[test]
fn equal_name_is_same_owner_without_decimal_key_fields() {
    let name = String::from("HYPE");
    let owners = OwnerLookup::Tree([(name.clone(), [0xab; 20])].into());
    for sz in 0..=255 {
        for wei in [0, 5, 8, 255] {
            let spec = node115_token_id::TokenSpec { name: &name, sz_decimals: sz, wei_decimals: wei };
            assert_eq!(owners.get(&spec.name.to_owned()), Some(&[0xab; 20]));
        }
    }
}
