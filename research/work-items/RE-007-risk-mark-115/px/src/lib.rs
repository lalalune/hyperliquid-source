//! MIT. ABI model for the two indexed vectors and the premium callback.
//! Only the caller of the callback is compared with node #115.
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

// Keep the book access across the crate boundary until ThinLTO.
// The oracle accessor can inline earlier. Each panic retains its own location.
#[no_mangle]
pub fn book_for_asset(books: &Books, asset: u64) -> &Book {
    &books.0[(asset % 10000) as usize]
}
impl Oracle {
    pub fn px(&self, asset: u64) -> u64 {
        self.0[(asset % 10000) as usize].px
    }
}

pub enum Mark {
    Computed(f64),
    Oracle(u64),
}
pub fn push_mark(v: &mut Vec<(u64, Mark)>, m: (u64, Mark)) {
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

// Synthetic fixture. The observed second word selects presence. The formula
// and context are test inputs, not a claim about the premium calculation.
#[inline(never)]
pub fn quote(ctx: &Ctx, asset: u64, oracle: u64, book: &Book, p: &Params) -> Option<Quote> {
    if !ctx.on {
        return None;
    }
    let tag = NonZeroU64::new(book.w[0])?;
    Some(Quote {
        px: f64::from_bits(book.w[1]),
        tag,
        n: asset ^ oracle ^ ctx.w[0] ^ p.k,
    })
}
