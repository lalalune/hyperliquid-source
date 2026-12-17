#![forbid(unsafe_code)]
#![allow(dead_code)]
use indexmap::map::RawEntryApiV1;
use indexmap::IndexMap;
use std::hint::black_box;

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

impl Book {
    #[inline]
    fn id2_of(&self, key: u64) -> Option<u64> {
        self.ids2.get(&key).copied()
    }

    #[inline]
    fn asset_of(&self, key: u64) -> Option<&Asset> {
        self.assets.get(&key)
    }
}

#[inline(never)]
pub fn linked(book: &Book, key: u64) -> bool {
    let Some(&a) = book.ids.get(&key) else {
        return false;
    };
    let Some(b) = book.id2_of(a) else {
        return false;
    };
    match book.asset_of(b) {
        Some(asset) => asset.rest[3] == a,
        None => false,
    }
}

#[inline(never)]
pub fn other_id(b: &mut Book, k: u64) -> u64 { *b.ids.entry(k).or_insert(1) }
#[inline(never)]
pub fn other_asset(b: &mut Book, k: u64) -> u64 { b.assets.entry(k).or_insert_with(|| Asset { name: String::new(), rest: [0; 10] }).rest[1] }
#[inline(never)]
pub fn raw_id(b: &Book, h: u64, k: u64) -> u64 { b.ids.raw_entry_v1().from_key_hashed_nocheck(h, &k).map_or(0, |r| *r.1) }
#[inline(never)]
pub fn raw_asset(b: &Book, h: u64, k: u64) -> u64 { b.assets.raw_entry_v1().from_key_hashed_nocheck(h, &k).map_or(0, |r| r.1.rest[0]) }

fn main() {
    black_box(other_id as fn(&mut Book, u64) -> u64);
    black_box(other_asset as fn(&mut Book, u64) -> u64);
    black_box(raw_id as fn(&Book, u64, u64) -> u64);
    black_box(raw_asset as fn(&Book, u64, u64) -> u64);
    black_box(linked as fn(&Book, u64) -> bool);
}
