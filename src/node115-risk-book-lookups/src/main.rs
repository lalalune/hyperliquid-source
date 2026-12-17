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
    let side = if row.key_a == key {
        Some((id, Side::A))
    } else if row.key_b == key {
        Some((id, Side::B))
    } else {
        return Err(LookupError::E2);
    };
    Ok(side)
}

#[inline(never)]
pub fn other_row(b: &mut Book, k: u64) -> u64 { b.rows.entry(k).or_insert_with(|| Row { wide: 0, f10: 0, key_a: 0, f20: [0; 3], key_b: 0, f40: [0; 6], px: 0.0, f78: [0; 3] }).f10 }
#[inline(never)]
pub fn other_id(b: &mut Book, k: u64) -> u64 { *b.ids.entry(k).or_insert(1) }
#[inline(never)]
pub fn raw_row(b: &Book, h: u64, k: u64) -> u64 { b.rows.raw_entry_v1().from_key_hashed_nocheck(h, &k).map_or(0, |r| r.1.f10) }
#[inline(never)]
pub fn raw_id(b: &Book, h: u64, k: u64) -> u64 { b.ids.raw_entry_v1().from_key_hashed_nocheck(h, &k).map_or(0, |r| *r.1) }

fn main() {
    black_box(other_row as fn(&mut Book, u64) -> u64);
    black_box(other_id as fn(&mut Book, u64) -> u64);
    black_box(raw_row as fn(&Book, u64, u64) -> u64);
    black_box(raw_id as fn(&Book, u64, u64) -> u64);
    black_box(row_px as fn(&Book, u64) -> Result<f64, LookupError>);
    black_box(side_of as fn(&Book, u64) -> Result<Option<(u64, Side)>, LookupError>);
}
