//! RE-004 clean-room model of node 115 FDE 0x420e860 (spot pair lookup through a hybrid book).
use std::collections::{BTreeMap, VecDeque};
use std::hint::black_box;

#[repr(C)]
pub struct Val {
    pub pad0: [u64; 2],
    pub f1: f64,
    pub pad1: [u64; 4],
    pub x: u64,
    pub f2: f64,
}

pub enum Book {
    Small(VecDeque<(u64, Val)>),
    Large(BTreeMap<u64, Val>),
}

impl Book {
    pub fn get(&self, k: &u64) -> Option<&Val> {
        match self {
            Book::Small(d) => {
                let i = d.binary_search_by(|(x, _)| x.cmp(k)).ok()?;
                d.get(i).map(|(_, v)| v)
            }
            Book::Large(m) => m.get(k),
        }
    }
}

#[repr(C)]
pub struct Pair {
    pub tokens: [u64; 2],
    pub c: u64,
    pub d: u64,
}

#[repr(C)]
pub struct Token {
    pub pad0: [u64; 10],
    pub spots: Vec<u64>,
    pub pad1: [u64; 30],
}

#[repr(C)]
pub struct Meta {
    pub kind: u32,
    pub token: u64,
    pub universe: Vec<Pair>,
    pub tokens: Vec<Token>,
}

#[repr(C)]
pub struct Out {
    pub spot: u64,
    pub x: u64,
    pub f1: f64,
    pub f2: f64,
}

impl Meta {
    pub fn quote(&self, i: u64) -> u64 {
        self.spot(i as usize).tokens[1]
    }
}

#[inline(never)]
pub fn lookup(book: &Book, meta: &Meta, quote: u64) -> Option<Out> {
    if meta.kind != 1 {
        return None;
    }
    let tok = meta.token_info(meta.token as usize);
    let a = *tok.spots.iter().find(|&&i| meta.quote(i) == 0)?;
    let b = *tok.spots.iter().find(|&&i| meta.quote(i) == quote)?;
    book.get(&a).map(|v| {
        let x = v.x;
        Out { spot: b, f2: v.f2, x: x / 100, f1: v.f1 }
    })
}

#[inline(never)]
pub fn reset(book: &mut Book) {
    *book = Book::Small(VecDeque::new());
}

#[inline(never)]
pub fn drain_large(m: BTreeMap<u64, Val>) -> Vec<(u64, Val)> {
    m.into_iter().collect()
}

pub fn anchor_sl(b: &Book, m: &Meta) {
    black_box(reset as fn(&mut Book));
    black_box(drain_large as fn(BTreeMap<u64, Val>) -> Vec<(u64, Val)>);
    black_box(lookup(black_box(b), black_box(m), black_box(3)));
}

/// Value record built by node 115 FDE 0x420e760 (72 bytes, the same layout `lookup` reads:
/// `f1` at +0x10, `x` at +0x38, `f2` at +0x40). Field names are inferred, not recovered.
/// `pending` is a `repr(C)` arrayvec 0.7.9 `ArrayVec<u64, 1>`: the target stores a 4-byte zero
/// length at +0x20 and leaves +0x28 unwritten. It has no niche, so `Option<Rec>` keeps its own tag.
#[repr(C)]
pub struct Rec {
    pub a: u64,
    pub b: u64,
    pub f1: f64,
    pub c: u64,
    pub pending: arrayvec::ArrayVec<u64, 1>,
    pub e: u64,
    pub x: u64,
    pub f2: f64,
}

/// Second argument of 0x420e760: passed by every caller in rdx, never read by the body.
pub struct Ctx;

/// Model of node 115 FDE 0x420e760. `n` is scaled by 100 unless `n * 10_000` would overflow,
/// rounded down to a multiple of 100 and accepted only below `u64::MAX / 100`; `f1` is floored at
/// 10.0 (compare-select, no NaN handling). The base crate's cached argument summary
/// (LazyLock 0x64f01c0) is forced on the accepted path and its value is not used.
#[inline(never)]
pub fn new_rec(e: u64, _ctx: &Ctx, n: u64, f1: f64, f2: f64) -> Option<Rec> {
    let s = if n > u64::MAX / 10_000 { n } else { n * 100 };
    let x = s / 100 * 100;
    if x < u64::MAX / 100 {
        let _ = node115_base::build_mode::cached_arguments();
        Some(Rec { a: 0, b: 0, f1: if f1 < 10.0 { 10.0 } else { f1 }, c: 0, pending: arrayvec::ArrayVec::new(), e, x, f2 })
    } else {
        None
    }
}

pub fn anchor_rec() {
    black_box(new_rec as fn(u64, &Ctx, u64, f64, f64) -> Option<Rec>);
}
