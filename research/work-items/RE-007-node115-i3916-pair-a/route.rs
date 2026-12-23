//! RE-007, #115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
//! MIT. Adapted from src/node115-risk-spot-price-route/main.rs and the RE-004 tick-hash-chain probe.
//! Use the owned asset kernel for the two-leg exit. Only ext::price stays opaque.
#[path = "../../../src/node115-risk-book-chain/src/main.rs"]
mod book;

use std::hint::black_box;

#[repr(C)]
struct Token {
    head: [u64; 9],
    size: u8,
    wei: u8,
    pad: [u8; 6],
    pairs: Vec<usize>,
    rest: [u64; 30],
}
#[repr(C)]
struct Meta {
    pairs: Vec<[usize; 4]>,
    tokens: Vec<Token>,
}
#[repr(C)]
struct Spot {
    head: [u64; 2],
    meta: Meta,
    middle: [u64; 3],
    book: book::Book,
}

impl Meta {
    fn list(&self, k: usize) -> &[usize] {
        &spot_meta::token(&self.tokens, k).pairs
    }
    fn quote(&self, p: usize) -> usize {
        spot_meta::spot(&self.pairs, p)[1]
    }
    fn direct(&self, indices: &[usize]) -> Option<usize> {
        indices.iter().copied().find(|&p| self.quote(p) == 0)
    }
}
// Match the observed three lookups with by-value intermediate keys.
impl book::Book {
    fn successor(&self, id: u64) -> Option<u64> {
        self.ids2.get(&id).copied()
    }
    fn record(&self, id: u64) -> Option<&book::Asset> {
        self.assets.get(&id)
    }
}

#[inline(always)]
fn suppressed(b: &book::Book, k: u64) -> bool {
    let Some(&first) = b.ids.get(&k) else {
        return false;
    };
    let Some(second) = b.successor(first) else {
        return false;
    };
    b.record(second).is_some_and(|row| row.rest[3] == first)
}

#[path = "../../../src/node115-assets/src/scaled_product.rs"]
#[allow(dead_code)]
mod kernel;
#[path = "../RE-004-i3908-b19-wire-asset-and-scaled-product/harness/l1/src/spot_meta.rs"]
mod spot_meta;
use std::num::NonZeroU64;
#[inline(never)]
fn combine(a: u64, b: u64, p: usize, m: &Meta) -> u64 {
    let t = spot_meta::token(&m.tokens, m.quote(p));
    let factor = t.factor();
    kernel::scaled_product(a, b, spot_meta::wei_per_sz(factor))
}

#[inline(never)]
fn route(s: &Spot, k: usize, ctx: &u64) -> u64 {
    if k == 0 || suppressed(&s.book, k as u64) {
        return 0;
    }
    let m = &s.meta;
    let pairs = m.list(k);
    if let Some(direct) = m.direct(pairs) {
        return ext::price(s as *const _ as *const u8, direct, ctx);
    }
    let Some(&first) = pairs.first() else {
        return 0;
    };
    let mid = m.quote(first);
    let Some(other) = m.direct(m.list(mid)) else {
        return 0;
    };
    let a = ext::price(s as *const _ as *const u8, other, ctx);
    let b = ext::price(s as *const _ as *const u8, first, ctx);
    combine(a, b, first, m)
}

fn main() {
    black_box(route as fn(&Spot, usize, &u64) -> u64);
    black_box(book::other_asset as fn(&mut book::Book, u64) -> u64);
    black_box(book::other_id as fn(&mut book::Book, u64) -> u64);
    black_box(book::raw_id as fn(&book::Book, u64, u64) -> u64);
    black_box(book::raw_asset as fn(&book::Book, u64, u64) -> u64);
}

use std::hash::{BuildHasher, Hasher, RandomState};
#[unsafe(no_mangle)]
// Keep the two additional widths observed in the disjoint writer callers.
pub fn hash16(state: &RandomState, word: &[u8; 16]) -> u64 {
    let mut h = state.build_hasher();
    h.write(word);
    h.finish()
}

#[unsafe(no_mangle)]
pub fn hash20(state: &RandomState, word: &[u8; 20]) -> u64 {
    let mut h = state.build_hasher();
    h.write(word);
    h.finish()
}
impl Token {
    fn factor(&self) -> Option<NonZeroU64> {
        let n = self.wei.checked_sub(self.size)?;
        NonZeroU64::new(10).unwrap().checked_pow(n.into())
    }
}

// Replace the opaque price boundary only in the Rust fixture executable.
#[cfg(test)]
#[path = "cases.rs"]
mod ext;
