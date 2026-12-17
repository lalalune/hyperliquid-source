#![forbid(unsafe_code)]
#![allow(dead_code)]
use indexmap::IndexMap;
use indexmap::map::RawEntryApiV1;
use std::hint::black_box;

#[repr(u16)]
pub enum RiskError {
    Msg(String) = 0,
    Pair(String, String) = 2,
    Missing = 0xfc,
    Last = 0x1a1,
}

#[derive(Clone)]
pub struct Row {
    pub wide: u128,
    pub rest: [u64; 16],
}

#[repr(C)]
pub struct Book {
    pub head: [u8; 0x90],
    pub rows: IndexMap<u64, Row>,
}

#[repr(C)]
pub struct Table {
    pub head: [u8; 0x48],
    pub vals: IndexMap<u64, u64>,
}

#[inline(never)]
pub fn require_row(book: &Book, key: u64) -> Result<(), RiskError> {
    if book.rows.contains_key(&key) {
        Ok(())
    } else {
        Err(RiskError::Missing)
    }
}

#[inline(never)]
pub fn value_of(t: &Table, key: u64) -> Option<u64> {
    t.vals.get(&key).copied()
}
#[inline(never)]
pub fn other_row_0(b: &mut Book, k: u64) -> u64 { b.rows.entry(k).or_insert_with(|| Row{wide:0,rest:[0;16]}).rest[1] }
#[inline(never)]
pub fn other_val_0(t: &mut Table, k: u64) -> u64 { *t.vals.entry(k).or_insert(0) }
#[inline(never)]
pub fn raw_row_0(b: &Book, h: u64, k: u64) -> u64 { b.rows.raw_entry_v1().from_key_hashed_nocheck(h, &k).map_or(0, |r| r.1.rest[0]) }
#[inline(never)]
pub fn raw_val_0(t: &Table, h: u64, k: u64) -> u64 { t.vals.raw_entry_v1().from_key_hashed_nocheck(h, &k).map_or(0, |r| *r.1) }
fn main() {
    black_box(raw_row_0 as fn(&Book, u64, u64) -> u64);
    black_box(raw_val_0 as fn(&Table, u64, u64) -> u64);
    black_box(other_row_0 as fn(&mut Book, u64) -> u64);
    black_box(other_val_0 as fn(&mut Table, u64) -> u64);
    black_box(require_row as fn(&Book, u64) -> Result<(), RiskError>);
    black_box(value_of as fn(&Table, u64) -> Option<u64>);
}
