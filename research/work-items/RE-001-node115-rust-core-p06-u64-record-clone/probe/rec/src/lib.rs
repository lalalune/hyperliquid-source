//! Layout-equivalent stand-in for the 216-byte map value whose derived Clone #115 has at 0x5205190 and 0x3916cd0.
//! Offsets, niches and declaration order follow the #115 loads and stores (README); names and exact field types are
//! placeholders, not the node's.
use std::collections::{BTreeMap, VecDeque};
use std::cell::Cell;
use std::num::NonZeroU64;

#[derive(Clone)]
pub struct Inner {
    pub n: u64,
    pub hashes: Vec<[u64; 4]>,
    pub addr: [u8; 20],
}

#[derive(Clone)]
pub struct X {
    pub c: Vec<u64>,
    pub d: [u64; 2],
}

#[derive(Clone, Copy)]
pub struct Maybe(pub Option<u64>);

#[derive(Clone, Copy)]
#[repr(u64)]
pub enum Kind {
    Spot = 0,
    Perp = 1,
}

#[derive(Clone)]
pub struct Pair {
    pub p: Option<u64>,
    pub q: [u64; 2],
}

#[derive(Clone, Copy)]
pub struct Flagged {
    pub set: bool,
    pub v: [u8; 16],
}

#[derive(Clone)]
pub struct Common {
    pub g: Cell<u64>,
    pub h: bool,
    pub x: X,
    pub b: Pair,
    pub e: Option<Inner>,
    pub f: NonZeroU64,
    pub i: Flagged,
    pub m: u8,
}

#[derive(Clone)]
pub struct New {
    pub l: [u64; 2],
    pub a: Maybe,
    pub common: Common,
    pub k: (NonZeroU64, u64),
}

#[derive(Clone)]
pub struct Old {
    pub p: Kind,
    pub q: Kind,
    pub common: Common,
    pub k: u64,
    pub l: u16,
}

#[derive(Clone)]
pub enum Rec {
    Old(Old),
    New(New),
}

const _: () = assert!(std::mem::size_of::<Rec>() == 0xd8);
const _: () = assert!(std::mem::offset_of!(Old, common) == 0x10 && std::mem::offset_of!(New, common) == 0x10);
const _: () = assert!(std::mem::offset_of!(Common, f) == 0x80 && std::mem::offset_of!(Common, g) == 0x88 && std::mem::offset_of!(Common, x) == 0x20);
const _: () = assert!(std::mem::offset_of!(New, k) == 0xb8 && std::mem::offset_of!(New, l) == 0xc8);

#[inline(never)]
pub fn clone_map(m: &BTreeMap<u64, Rec>) -> BTreeMap<u64, Rec> {
    m.clone()
}

#[inline(never)]
pub fn clone_deque(m: &VecDeque<Rec>) -> VecDeque<Rec> {
    m.clone()
}
