//! Layout and behaviour checks for node #115 0x3c09af0 (linked), RE-007.

#[path = "../src/main.rs"]
#[allow(dead_code)]
mod chain;

use chain::{linked, Asset, Book};
use indexmap::IndexMap;
use std::mem::{offset_of, size_of};

fn asset(v: u64) -> Asset {
    let mut rest = [0; 10];
    rest[3] = v;
    Asset { name: String::new(), rest }
}

#[test]
fn layouts_match_target_offsets() {
    assert_eq!(offset_of!(Book, ids), 0x00); // hasher +0x38/+0x40
    assert_eq!(offset_of!(Book, ids2), 0x48); // entries +0x50/+0x58, hasher +0x80
    assert_eq!(offset_of!(Book, assets), 0xd8); // entries +0xe0/+0xe8, hasher +0x110
    assert_eq!(size_of::<Asset>(), 0x68); // bucket 0x78
}

#[test]
fn linked_follows_all_three_maps() {
    let mut b = Book { ids: IndexMap::new(), ids2: IndexMap::new(), rows: IndexMap::new(), assets: IndexMap::new() };
    assert!(!linked(&b, 1));
    b.ids.insert(1, 7);
    assert!(!linked(&b, 1)); // no ids2 entry
    b.ids2.insert(7, 70);
    assert!(!linked(&b, 1)); // no asset
    b.assets.insert(70, asset(7));
    assert!(linked(&b, 1));
    b.assets.insert(70, asset(8));
    assert!(!linked(&b, 1)); // asset field does not point back
    for k in [0, u64::MAX, 1 << 50] {
        b.ids.insert(k, k ^ 1);
        b.ids2.insert(k ^ 1, k);
        b.assets.insert(k, asset(k ^ 1));
    }
    assert!(linked(&b, u64::MAX));
    assert!(linked(&b, 1 << 50));
    assert!(!linked(&b, 5));
}
