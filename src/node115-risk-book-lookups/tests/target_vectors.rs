//! Layout and behaviour checks for node #115 0x3c07530 (row_px, matched) and
//! 0x3c087b0 (side_of, extent mismatch), RE-007.

#[path = "../src/main.rs"]
#[allow(dead_code)]
mod book;

use book::{row_px, side_of, Book, LookupError, Row, Side};
use indexmap::IndexMap;
use std::mem::{offset_of, size_of};

fn row(key_a: u64, key_b: u64, px: f64) -> Row {
    Row { wide: 0, f10: 0, key_a, f20: [0; 3], key_b, f40: [0; 6], px, f78: [0; 3] }
}

#[test]
fn layouts_match_target_offsets() {
    assert_eq!(offset_of!(Book, ids), 0x00); // entries +0x08/+0x10, hasher +0x38
    assert_eq!(offset_of!(Book, ids2), 0x48);
    assert_eq!(offset_of!(Book, rows), 0x90); // entries +0x98/+0xa0, hasher +0xc8
    assert_eq!(size_of::<Row>(), 0x90);
    assert_eq!(offset_of!(Row, key_a), 0x18);
    assert_eq!(offset_of!(Row, key_b), 0x38);
    assert_eq!(offset_of!(Row, px), 0x70);
    // Option<(u64, Side)> uses Side's niche (None = 2); Err takes the next value (3).
    assert_eq!(size_of::<Result<Option<(u64, Side)>, LookupError>>(), 16);
}

#[test]
fn side_of_and_row_px_paths() {
    let mut b = Book { ids: IndexMap::new(), ids2: IndexMap::new(), rows: IndexMap::new() };
    assert_eq!(side_of(&b, 10), Ok(None));
    assert_eq!(row_px(&b, 1), Err(LookupError::E4));
    b.ids.insert(10, 1);
    assert_eq!(side_of(&b, 10), Err(LookupError::E4)); // id without a row
    b.rows.insert(1, row(10, 20, 2.5));
    assert_eq!(side_of(&b, 10), Ok(Some((1, Side::A))));
    assert_eq!(row_px(&b, 1), Ok(2.5));
    b.ids.insert(20, 1);
    b.ids.insert(30, 1);
    assert_eq!(side_of(&b, 20), Ok(Some((1, Side::B))));
    assert_eq!(side_of(&b, 30), Err(LookupError::E2)); // row matches neither key
    assert_eq!(side_of(&b, 40), Ok(None));
    b.rows.insert(2, row(0, 0, f64::NAN));
    assert!(row_px(&b, 2).unwrap().is_nan());
}
