#![forbid(unsafe_code)]
#![allow(dead_code)]
use indexmap::map::RawEntryApiV1;
use indexmap::IndexMap;
use std::hint::black_box;
use std::collections::BTreeSet;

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
    pub ids: IndexMap<u64, u64>,
    pub ids2: IndexMap<u64, u64>,
    pub rows: IndexMap<u64, Row>,
    pub assets: IndexMap<u64, Asset>,
}

#[repr(C)]
pub struct Slot {
    pub key: u64,
    pub rest: [u64; 3],
}

#[repr(C)]
pub struct State {
    pub head: [u64; 2],
    pub slots: Vec<Slot>,
    pub mid: [u64; 6],
    pub book: Book,
    pub gap: [u64; 19],
    pub held: BTreeSet<u64>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Status {
    NoId = 0,
    Held = 1,
    Live = 2,
}

impl Book {
    #[inline]
    fn id_of(&self, key: u64) -> Option<u64> {
        self.ids.get(&key).copied()
    }

    #[inline]
    fn row_of(&self, key: u64) -> Option<&Row> {
        self.rows.get(&key)
    }
}

#[inline(never)]
pub fn status(state: &State, idx: usize) -> Status {
    let key = state.slots[idx].key;
    if state.held.contains(&key) {
        return Status::Held;
    }
    let Some(&a) = state.book.ids.get(&key) else {
        return Status::NoId;
    };
    if state.book.row_of(a).is_some() {
        Status::Live
    } else {
        Status::Held
    }
}

#[inline(never)]
pub fn other_id(b: &mut Book, k: u64) -> u64 { *b.ids.entry(k).or_insert(1) }
#[inline(never)]
pub fn other_row(b: &mut Book, k: u64) -> u64 { b.rows.entry(k).or_insert_with(|| Row { wide: 0, rest: [0; 16] }).rest[1] }
#[inline(never)]
pub fn raw_id(b: &Book, h: u64, k: u64) -> u64 { b.ids.raw_entry_v1().from_key_hashed_nocheck(h, &k).map_or(0, |r| *r.1) }
#[inline(never)]
pub fn raw_row(b: &Book, h: u64, k: u64) -> u64 { b.rows.raw_entry_v1().from_key_hashed_nocheck(h, &k).map_or(0, |r| r.1.rest[0]) }

fn main() {
    black_box(other_id as fn(&mut Book, u64) -> u64);
    black_box(other_row as fn(&mut Book, u64) -> u64);
    black_box(raw_id as fn(&Book, u64, u64) -> u64);
    black_box(raw_row as fn(&Book, u64, u64) -> u64);
    black_box(status as fn(&State, usize) -> Status);
}
