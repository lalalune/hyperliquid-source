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

#[derive(Clone)]
pub struct Row {
    pub wide: u128,
    pub rest: [u64; 16],
}

#[derive(Clone)]
pub struct Asset {
    pub name: String,
    pub rest: [u64; 10],
}

#[repr(C)]
pub struct Book {
    pub head: [u8; 0x90],
    pub rows: IndexMap<u64, Row>,
    pub assets: IndexMap<u64, Asset>,
}

#[inline(never)]
pub fn row(book: &Book, key: u64) -> Result<&Row, LookupError> {
    book.rows.get(&key).ok_or(LookupError::E4)
}

#[inline(never)]
pub fn asset(book: &Book, key: u64) -> Result<&Asset, LookupError> {
    book.assets.get(&key).ok_or(LookupError::E24)
}

#[inline(never)]
pub fn other_row(b: &mut Book, k: u64) -> u64 { b.rows.entry(k).or_insert_with(|| Row { wide: 0, rest: [0; 16] }).rest[1] }
#[inline(never)]
pub fn other_asset(b: &mut Book, k: u64) -> u64 { b.assets.entry(k).or_insert_with(|| Asset { name: String::new(), rest: [0; 10] }).rest[1] }
#[inline(never)]
pub fn raw_row(b: &Book, h: u64, k: u64) -> u64 { b.rows.raw_entry_v1().from_key_hashed_nocheck(h, &k).map_or(0, |r| r.1.rest[0]) }
#[inline(never)]
pub fn raw_asset(b: &Book, h: u64, k: u64) -> u64 { b.assets.raw_entry_v1().from_key_hashed_nocheck(h, &k).map_or(0, |r| r.1.rest[0]) }

fn main() {
    black_box(other_row as fn(&mut Book, u64) -> u64);
    black_box(other_asset as fn(&mut Book, u64) -> u64);
    black_box(raw_row as fn(&Book, u64, u64) -> u64);
    black_box(raw_asset as fn(&Book, u64, u64) -> u64);
    black_box(row as fn(&Book, u64) -> Result<&Row, LookupError>);
    black_box(asset as fn(&Book, u64) -> Result<&Asset, LookupError>);
}
