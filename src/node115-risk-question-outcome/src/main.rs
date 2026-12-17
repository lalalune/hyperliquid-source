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
    Unknown = 8,
    Mismatch = 15,
}

#[repr(u16)]
pub enum RiskError {
    Msg(String) = 0,
    Pair(String, String) = 2,
    Missing = 0xfc,
    Static(&'static str) = 0x191,
    Sub(Code) = 0x193,
    Last = 0x1a1,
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

impl Ctx {
    #[inline]
    fn slot_of(&self, token: u64) -> Result<u64, Code> {
        let token = self.tokens.get(token as usize).unwrap();
        if token.pxs.len() != 1 {
            return Err(Code::NoPx);
        }
        Ok(self.slots[token.pxs[0] as usize].rest[0])
    }
}

#[inline(never)]
pub fn side_slots(row: &Row, ctx: &Ctx) -> (Result<u64, Code>, Result<u64, Code>) {
    (ctx.slot_of(row.rest[3]), ctx.slot_of(row.rest[7]))
}

#[inline(never)]
pub fn same_slot(row: &Row, ctx: &Ctx) -> Result<u64, Code> {
    let (a, b) = side_slots(row, ctx);
    let a = a?;
    let b = b?;
    if a == b {
        Ok(a)
    } else {
        Err(Code::Mismatch)
    }
}

impl Book {
    #[inline]
    fn asset_of(&self, key: u64) -> Option<&Asset> {
        self.assets.get(&key)
    }

    #[inline]
    fn row_of(&self, key: u64) -> Option<&Row> {
        self.rows.get(&key)
    }
}

#[inline(never)]
pub fn question_outcome<'a>(book: &'a Book, question: u64, outcome: u64, ctx: &Ctx) -> Result<&'a Asset, RiskError> {
    let Some(q) = book.asset_of(question) else {
        return Err(RiskError::Sub(Code::Unknown));
    };
    if q.rest[6] > 99 {
        return Err(RiskError::Static("too many outcomes for question"));
    }
    let Some(row) = book.row_of(q.rest[3]) else {
        return Err(RiskError::Sub(Code::Unknown));
    };
    let (a, b) = side_slots(row, ctx);
    let slot = match (a.ok(), b.ok()) {
        (Some(a), Some(b)) if a == b => a,
        _ => return Err(RiskError::Sub(Code::Unknown)),
    };
    if slot != outcome {
        return Err(RiskError::Static("outcome not compatible with question"));
    }
    Ok(q)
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
    black_box(side_slots as fn(&Row, &Ctx) -> (Result<u64, Code>, Result<u64, Code>));
    black_box(same_slot as fn(&Row, &Ctx) -> Result<u64, Code>);
    black_box(question_outcome as for<'a> fn(&'a Book, u64, u64, &Ctx) -> Result<&'a Asset, RiskError>);
    black_box(other_row as fn(&mut Book, u64) -> u64);
    black_box(other_asset as fn(&mut Book, u64) -> u64);
    black_box(raw_row as fn(&Book, u64, u64) -> u64);
    black_box(raw_asset as fn(&Book, u64, u64) -> u64);
}
