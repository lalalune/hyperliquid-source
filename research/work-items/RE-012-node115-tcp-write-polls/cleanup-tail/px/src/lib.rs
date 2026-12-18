//! Upstream-crate stand-ins for node 115 0x24e5d00: the order-book rows (l1/src/books.rs Index),
//! the oracle rows (oracle.rs row accessor) and the out-of-line pricing call (GOT callee 0x44d9060). MIT.
use std::ptr::NonNull;
pub struct Book { pub w: [u64; 36] }
pub struct OraclePx { pub px: u64, pub rest: [u64; 11] }
pub struct Ctx { pub w: [u64; 45], pub on: bool }
pub struct Params { pub k: u64 }
pub struct Tag(pub u8);
pub static TAG: Tag = Tag(1);
#[repr(C)]
pub struct Quote { pub px: f64, pub src: NonNull<Tag>, pub n: u64 }

#[inline(never)]
pub fn quote(ctx: &Ctx, asset: u64, oracle: u64, book: &Book, p: &Params) -> Option<Quote> {
    let i = (asset % 10000) as usize;
    if !ctx.on || book.w[i % 36] == 0 { return None; }
    let px = (oracle as f64 / p.k as f64).clamp(-1e300, 1e300);
    Some(Quote { px, src: NonNull::from(&TAG), n: book.w[0] ^ ctx.w[i % 45] })
}

pub struct Books(pub Vec<Book>);
impl std::ops::Index<usize> for Books { type Output = Book; fn index(&self, i: usize) -> &Book { &self.0[i] } }
pub struct Oracle(pub Vec<OraclePx>);
impl Oracle { pub fn px(&self, asset: u64) -> u64 { self.0[(asset % 10000) as usize].px } }

pub enum Mark { Computed(f64), Oracle(u64) }
pub fn push_mark(v: &mut Vec<(u64, Mark)>, m: (u64, Mark)) { v.push(m) }
