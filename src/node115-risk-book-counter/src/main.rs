#![forbid(unsafe_code)]
#![allow(dead_code)]
use indexmap::map::RawEntryApiV1;
use indexmap::IndexMap;
use std::hint::black_box;
use std::num::NonZeroU64;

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
pub struct Token {
    pub head: [u64; 10],
    pub pxs: Vec<u64>,
    pub tail: [u64; 30],
}

#[repr(C)]
pub struct Ctx {
    pub slots: Vec<Slot>,
    pub tokens: Vec<Token>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Code {
    NoPx = 0,
    SameSide = 1,
    C2 = 2,
    NoId = 3,
    NoRow = 4,
    C5 = 5,
    C6 = 6,
    C7 = 7,
    TooBig = 8,
    Full = 9,
}

#[repr(C)]
pub struct Quote {
    pub px: u64,
    pub room: NonZeroU64,
}

const ONE: u64 = 100_000_000;

impl Book {
    #[inline]
    fn id_of(&self, key: u64) -> Option<u64> {
        self.ids.get(&key).copied()
    }

    #[inline]
    fn row_of(&self, key: u64) -> Option<&Row> {
        self.rows.get(&key)
    }

    #[inline]
    fn other_side(&self, key: u64) -> Result<u64, Code> {
        let Some(a) = self.id_of(key) else {
            return Err(Code::NoId);
        };
        let Some(row) = self.row_of(a) else {
            return Err(Code::NoRow);
        };
        if row.rest[3] != key {
            Ok(row.rest[3])
        } else if row.rest[7] != key {
            Ok(row.rest[7])
        } else {
            Err(Code::SameSide)
        }
    }
}

#[inline(never)]
pub fn counter_quote(book: &Book, idx: usize, amount: u64, ctx: &Ctx) -> Result<Quote, Code> {
    let key = ctx.slots[idx].key;
    let other = book.other_side(key)?;
    let token = ctx.tokens.get(other as usize).unwrap();
    if token.pxs.len() != 1 {
        return Err(Code::NoPx);
    }
    let px = token.pxs[0];
    if amount > ONE {
        return Err(Code::TooBig);
    }
    match NonZeroU64::new(ONE - amount) {
        Some(room) => Ok(Quote { px, room }),
        None => Err(Code::Full),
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
    black_box(counter_quote as fn(&Book, usize, u64, &Ctx) -> Result<Quote, Code>);
}
