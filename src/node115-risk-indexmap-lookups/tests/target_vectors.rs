//! Layout and behaviour checks for the node #115 IndexMap lookups
//! 0x3c06c10 (require_row) and 0x3c048f0 (value_of), RE-007.

#[path = "../src/main.rs"]
#[allow(dead_code)]
mod lookups;

use indexmap::IndexMap;
use lookups::{require_row, value_of, Book, RiskError, Row, Table};
use std::mem::{offset_of, size_of};

fn row(tag: u64) -> Row {
    Row { wide: tag as u128, rest: [tag; 16] }
}

#[test]
fn layouts_match_target_offsets() {
    // 0x3c06c10 reads entries ptr/len at +0x98/+0xa0 and hasher keys at +0xc8/+0xd0.
    assert_eq!(offset_of!(Book, rows), 0x90);
    // 0x3c048f0 reads entries ptr/len at +0x50/+0x58 and hasher keys at +0x80/+0x88.
    assert_eq!(offset_of!(Table, vals), 0x48);
    // The single-entry fast path compares the key at +0x98 of the entry.
    assert_eq!(size_of::<Row>(), 0x90);
    // Result<(), RiskError> is returned through memory (sret), tag u16 at offset 0.
    assert!(size_of::<Result<(), RiskError>>() > 16);
}

fn tag(r: &Result<(), RiskError>) -> u16 {
    match r {
        Ok(()) => 0x1a2,
        Err(RiskError::Missing) => 0xfc,
        Err(_) => 0,
    }
}

#[test]
fn require_row_covers_empty_single_and_hashed_paths() {
    let mut book = Book { head: [0; 0x90], rows: IndexMap::new() };
    assert_eq!(tag(&require_row(&book, 7)), 0xfc);
    book.rows.insert(7, row(7));
    assert_eq!(tag(&require_row(&book, 7)), 0x1a2);
    assert_eq!(tag(&require_row(&book, 8)), 0xfc);
    for k in [u64::MAX, 0, 1 << 63] {
        book.rows.insert(k, row(k));
    }
    assert_eq!(tag(&require_row(&book, u64::MAX)), 0x1a2);
    assert_eq!(tag(&require_row(&book, 9)), 0xfc);
}

#[test]
fn value_of_covers_empty_single_and_hashed_paths() {
    let mut t = Table { head: [0; 0x48], vals: IndexMap::new() };
    assert_eq!(value_of(&t, 1), None);
    t.vals.insert(1, 10);
    assert_eq!(value_of(&t, 1), Some(10));
    assert_eq!(value_of(&t, 2), None);
    t.vals.insert(u64::MAX, u64::MAX);
    t.vals.insert(0, 0);
    assert_eq!(value_of(&t, u64::MAX), Some(u64::MAX));
    assert_eq!(value_of(&t, 0), Some(0));
    assert_eq!(value_of(&t, 3), None);
}
