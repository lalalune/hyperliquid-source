#![forbid(unsafe_code)]
//! Whether a pair's base token is an outcome token.

use std::hint::black_box;

use indexmap::map::RawEntryApiV1;
use indexmap::IndexMap;

#[repr(C)]
pub struct SpotInfo {
    pub tokens: [usize; 2],
    pub rest: [u64; 2],
}

#[repr(C)]
pub struct SpotMeta {
    pub spot_infos: Vec<SpotInfo>,       // +0x00
    pub pad18: [u64; 6],                 // +0x18
    pub outcomes: IndexMap<usize, u64>,  // +0x48
}

/// Target `0x3d1a200` (180 B).
#[inline(never)]
pub fn outcome_scale_3d1a200(meta: &SpotMeta, spot: usize) -> u64 {
    let base = meta.spot_infos[spot].tokens[0];
    if meta.outcomes.get(&base).is_some() {
        1000
    } else {
        0
    }
}

#[inline(never)]
pub fn other_entry(meta: &mut SpotMeta, token: usize) -> u64 {
    *meta.outcomes.entry(token).or_insert(0)
}

#[inline(never)]
pub fn other_raw(meta: &SpotMeta, hash: u64, token: usize) -> u64 {
    meta.outcomes.raw_entry_v1().from_key_hashed_nocheck(hash, &token).map_or(0, |row| *row.1)
}

/// Second map type over the same key.
#[repr(C)]
pub struct Rows {
    pub rows: IndexMap<usize, [u64; 4]>,
}

#[inline(never)]
pub fn rows_contains(rows: &Rows, key: usize) -> bool {
    rows.rows.contains_key(&key)
}

#[inline(never)]
pub fn rows_entry(rows: &mut Rows, key: usize) -> u64 {
    rows.rows.entry(key).or_insert([0; 4])[1]
}

#[inline(never)]
pub fn rows_raw(rows: &Rows, hash: u64, key: usize) -> u64 {
    rows.rows.raw_entry_v1().from_key_hashed_nocheck(hash, &key).map_or(0, |row| row.1[0])
}

#[inline(never)]
pub fn anchor() {
    black_box(rows_contains as fn(&Rows, usize) -> bool);
    black_box(rows_entry as fn(&mut Rows, usize) -> u64);
    black_box(rows_raw as fn(&Rows, u64, usize) -> u64);
    black_box(other_raw as fn(&SpotMeta, u64, usize) -> u64);
    black_box(outcome_scale_3d1a200 as fn(&SpotMeta, usize) -> u64);
    black_box(other_entry as fn(&mut SpotMeta, usize) -> u64);
}
