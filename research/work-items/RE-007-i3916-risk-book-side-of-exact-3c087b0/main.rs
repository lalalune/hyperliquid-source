#![forbid(unsafe_code)]
#![allow(dead_code)]

use indexmap::map::RawEntryApiV1;
use indexmap::IndexMap;
use std::hint::black_box;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LookupError {
    E0 = 0,
    E1 = 1,
    E2 = 2,
    E3 = 3,
    E4 = 4,
    E5 = 5,
    E6 = 6,
    E7 = 7,
    E8 = 8,
    E9 = 9,
    E10 = 10,
    E11 = 11,
    E12 = 12,
    E13 = 13,
    E14 = 14,
    E15 = 15,
    E16 = 16,
    E17 = 17,
    E18 = 18,
    E19 = 19,
    E20 = 20,
    E21 = 21,
    E22 = 22,
    E23 = 23,
    E24 = 24,
    E25 = 25,
    E26 = 26,
    E27 = 27,
    E28 = 28,
    E29 = 29,
    E30 = 30,
    E31 = 31,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Side {
    A,
    B,
}

#[derive(Clone)]
#[repr(C)]
pub struct Row {
    pub wide: u128,
    pub f10: u64,
    pub key_a: u64,
    pub f20: [u64; 3],
    pub key_b: u64,
    pub f40: [u64; 6],
    pub px: f64,
    pub f78: [u64; 3],
}

#[repr(C)]
pub struct Book {
    pub ids: IndexMap<u64, u64>,
    pub ids2: IndexMap<u64, u64>,
    pub rows: IndexMap<u64, Row>,
}

impl Book {
    #[inline]
    fn id_of(&self, key: u64) -> Option<u64> {
        self.ids.get(&key).copied()
    }

    #[inline]
    fn row(&self, id: u64) -> Result<&Row, LookupError> {
        self.rows.get(&id).ok_or(LookupError::E4)
    }
}

#[inline(never)]
pub fn row_px(book: &Book, id: u64) -> Result<f64, LookupError> {
    book.row(id).map(|r| r.px)
}

#[inline(never)]
pub fn side_of(book: &Book, key: u64) -> Result<Option<(u64, Side)>, LookupError> {
    let Some(id) = book.id_of(key) else {
        return Ok(None);
    };
    let row = book.row(id)?;
    Ok(if row.key_a == key {
        Some((id, Side::A))
    } else if row.key_b == key {
        Some((id, Side::B))
    } else {
        return Err(LookupError::E2);
    })
}

#[inline(never)]
pub fn other_row(b: &mut Book, k: u64) -> u64 {
    b.rows
        .entry(k)
        .or_insert_with(|| Row {
            wide: 0,
            f10: 0,
            key_a: 0,
            f20: [0; 3],
            key_b: 0,
            f40: [0; 6],
            px: 0.0,
            f78: [0; 3],
        })
        .f10
}

#[inline(never)]
pub fn other_id(b: &mut Book, k: u64) -> u64 {
    *b.ids.entry(k).or_insert(1)
}

#[inline(never)]
pub fn raw_row(b: &Book, h: u64, k: u64) -> u64 {
    b.rows
        .raw_entry_v1()
        .from_key_hashed_nocheck(h, &k)
        .map_or(0, |r| r.1.f10)
}

#[inline(never)]
pub fn raw_id(b: &Book, h: u64, k: u64) -> u64 {
    b.ids
        .raw_entry_v1()
        .from_key_hashed_nocheck(h, &k)
        .map_or(0, |r| *r.1)
}

fn main() {
    black_box(other_row as fn(&mut Book, u64) -> u64);
    black_box(other_id as fn(&mut Book, u64) -> u64);
    black_box(raw_row as fn(&Book, u64, u64) -> u64);
    black_box(raw_id as fn(&Book, u64, u64) -> u64);
    black_box(row_px as fn(&Book, u64) -> Result<f64, LookupError>);
    black_box(side_of as fn(&Book, u64) -> Result<Option<(u64, Side)>, LookupError>);
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::mem::{offset_of, size_of};

    fn mk_row(key_a: u64, key_b: u64, px: f64) -> Row {
        Row {
            wide: 0,
            f10: 0,
            key_a,
            f20: [0; 3],
            key_b,
            f40: [0; 6],
            px,
            f78: [0; 3],
        }
    }

    fn empty_book() -> Book {
        Book {
            ids: IndexMap::new(),
            ids2: IndexMap::new(),
            rows: IndexMap::new(),
        }
    }

    #[test]
    fn node115_layout_offsets_match_binary() {
        assert_eq!(size_of::<Row>(), 0x90);
        assert_eq!(offset_of!(Row, key_a), 0x18);
        assert_eq!(offset_of!(Row, key_b), 0x38);
        assert_eq!(offset_of!(Row, px), 0x70);
        assert_eq!(offset_of!(Book, ids), 0x00);
        assert_eq!(offset_of!(Book, rows), 0x90);
        assert_eq!(size_of::<Result<Option<(u64, Side)>, LookupError>>(), 16);
    }

    #[test]
    fn side_of_empty_and_single_entry_fast_path() {
        let mut book = empty_book();
        assert_eq!(side_of(&book, 100), Ok(None));

        book.ids.insert(10, 7);
        assert_eq!(side_of(&book, 99), Ok(None));
        assert_eq!(side_of(&book, 10), Err(LookupError::E4));

        book.rows.insert(7, mk_row(10, 20, 42.5));
        assert_eq!(side_of(&book, 10), Ok(Some((7, Side::A))));
        assert_eq!(row_px(&book, 7), Ok(42.5));

        book.ids.clear();
        book.ids.insert(20, 7);
        assert_eq!(side_of(&book, 20), Ok(Some((7, Side::B))));

        book.ids.clear();
        book.ids.insert(30, 7);
        assert_eq!(side_of(&book, 30), Err(LookupError::E2));
    }

    #[test]
    fn side_of_multi_entry_hash_path_and_tie_break() {
        let mut book = empty_book();
        book.ids.insert(10, 1);
        book.ids.insert(20, 1);
        book.ids.insert(30, 2);
        book.ids.insert(40, 999);
        book.ids.insert(50, 3);

        book.rows.insert(1, mk_row(10, 20, 1.25));
        book.rows.insert(2, mk_row(99, 88, 2.5));
        book.rows.insert(3, mk_row(50, 50, 3.75));

        assert_eq!(side_of(&book, 10), Ok(Some((1, Side::A))));
        assert_eq!(side_of(&book, 20), Ok(Some((1, Side::B))));
        assert_eq!(side_of(&book, 30), Err(LookupError::E2));
        assert_eq!(side_of(&book, 40), Err(LookupError::E4));
        assert_eq!(side_of(&book, 50), Ok(Some((3, Side::A))));
        assert_eq!(side_of(&book, u64::MAX), Ok(None));
        assert_eq!(row_px(&book, 999), Err(LookupError::E4));
    }
}
