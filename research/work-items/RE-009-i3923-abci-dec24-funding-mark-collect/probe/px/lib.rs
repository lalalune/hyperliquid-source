//! Stand-ins for the two indexed vectors, the premium callback and the collected row.
//! Layouts and return convention follow RE-007-risk-mark-115 (same closure, sequential fold 0x24e5d00).
use std::num::NonZeroU64;

#[repr(C)]
pub struct Book {
    pub w: [u64; 36],
}

#[repr(C)]
pub struct OraclePx {
    pub px: u64,
    pub rest: [u64; 11],
}

pub struct Books(pub Vec<Book>);
pub struct Oracle(pub Vec<OraclePx>);

/// Stays outlined until ThinLTO, so that both index panics keep their own location.
#[no_mangle]
pub fn book_for_asset(books: &Books, asset: u64) -> &Book {
    &books.0[(asset % 10000) as usize]
}

impl Oracle {
    pub fn px(&self, asset: u64) -> u64 {
        self.0[(asset % 10000) as usize].px
    }
}

/// Two row types with one layout, one for each caller; see "Inference and limits" in the README.
pub enum MarkA {
    Computed(f64),
    Oracle(u64),
}

pub enum MarkB {
    Computed(f64),
    Oracle(u64),
}

/// Instantiate the vector growth upstream: #115 reaches it through the GOT.
pub fn push_a(v: &mut Vec<(u64, MarkA)>, m: (u64, MarkA)) {
    v.push(m)
}

pub fn push_b(v: &mut Vec<(u64, MarkB)>, m: (u64, MarkB)) {
    v.push(m)
}

#[repr(C)]
pub struct Quote {
    pub px: f64,
    pub tag: NonZeroU64,
    pub n: u64,
}

pub struct Ctx {
    pub w: [u64; 45],
    pub on: bool,
}

pub struct Params {
    pub k: u64,
}

/// Placeholder body: only the signature of 0x44d9060 matters here.
#[inline(never)]
pub fn quote(ctx: &Ctx, asset: u64, oracle: u64, book: &Book, p: &Params) -> Option<Quote> {
    if !ctx.on {
        return None;
    }
    let tag = NonZeroU64::new(book.w[0])?;
    Some(Quote { px: f64::from_bits(book.w[1]), tag, n: asset ^ oracle ^ ctx.w[0] ^ p.k })
}
