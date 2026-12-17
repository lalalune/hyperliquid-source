//! Layout and behaviour checks for node #115 0x3c068c0 (row) and 0x3c06b50 (asset), RE-007.

#[path = "../src/main.rs"]
#[allow(dead_code)]
mod goe;

use goe::{asset, row, Asset, Book, LookupError, Row};
use indexmap::IndexMap;
use std::mem::{offset_of, size_of};

fn book() -> Book {
    Book { head: [0; 0x90], rows: IndexMap::new(), assets: IndexMap::new() }
}

#[test]
fn layouts_match_target_offsets() {
    assert_eq!(offset_of!(Book, rows), 0x90); // entries at +0x98/+0xa0, hasher +0xc8
    assert_eq!(offset_of!(Book, assets), 0xd8); // entries at +0xe0/+0xe8, hasher +0x110
    assert_eq!(size_of::<Row>(), 0x90); // bucket 0xa0, key at +0x98
    assert_eq!(size_of::<Asset>(), 0x68); // bucket 0x78, key at +0x70
    assert_eq!(size_of::<Result<&Row, LookupError>>(), 16);
    assert_eq!(LookupError::E4 as u8, 0x04);
    assert_eq!(LookupError::E24 as u8, 0x18);
}

#[test]
fn lookups_cover_empty_single_and_hashed_paths() {
    let mut b = book();
    assert_eq!(row(&b, 1).err(), Some(LookupError::E4));
    assert_eq!(asset(&b, 1).err(), Some(LookupError::E24));
    b.rows.insert(1, Row { wide: 9, rest: [1; 16] });
    b.assets.insert(5, Asset { name: "x".into(), rest: [5; 10] });
    assert_eq!(row(&b, 1).map(|r| r.wide).ok(), Some(9));
    assert_eq!(row(&b, 2).err(), Some(LookupError::E4));
    assert_eq!(asset(&b, 5).map(|a| a.rest[0]).ok(), Some(5));
    for k in [0, u64::MAX, 1 << 40] {
        b.rows.insert(k, Row { wide: k as u128, rest: [0; 16] });
        b.assets.insert(k, Asset { name: String::new(), rest: [k; 10] });
    }
    assert_eq!(row(&b, u64::MAX).map(|r| r.wide).ok(), Some(u64::MAX as u128));
    assert_eq!(asset(&b, 1 << 40).map(|a| a.rest[9]).ok(), Some(1 << 40));
    assert_eq!(asset(&b, 7).err(), Some(LookupError::E24));
}
