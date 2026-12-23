//! RE-007 #3916. Linux x86-64 node #115, a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
//! Selector and product share the same pair and token vectors.
use std::collections::BTreeSet;
use std::num::NonZeroU64;

mod book;
#[allow(dead_code)] // The upstream harness also exports a standalone anchor.
mod product;
mod spot_meta;

#[repr(C)]
struct Token {
    head: [u64; 9],
    sz_decimals: u8,
    wei_decimals: u8,
    reserved: [u8; 6],
    pairs: Vec<usize>,
    rest: [u64; 30],
}

impl Token {
    fn factor(&self) -> Option<NonZeroU64> {
        let exponent = self.wei_decimals.checked_sub(self.sz_decimals)?;
        NonZeroU64::new(10).unwrap().checked_pow(exponent.into())
    }

    fn wei_per_sz(&self) -> NonZeroU64 {
        spot_meta::wei_per_sz(self.factor())
    }
}

mod meta {
    #[repr(C)]
    pub struct SpotMeta {
        pub spot_infos: Vec<[usize; 4]>,
        pub tokens: Vec<super::Token>,
    }
}

impl meta::SpotMeta {
    #[inline(always)]
    fn token(&self, k: usize) -> &Token {
        spot_meta::token(&self.tokens, k)
    }

    #[inline(always)]
    fn list(&self, k: usize) -> &[usize] {
        &self.token(k).pairs
    }

    fn quote(&self, p: usize) -> usize {
        spot_meta::spot(&self.spot_infos, p)[1]
    }

    fn direct(&self, indices: &[usize]) -> Option<usize> {
        indices.iter().copied().find(|&p| self.quote(p) == 0)
    }
}

// The reader at 0x3c11570 also sees the first and third maps and the set.
// Its view of each pair starts at that pair's first word.
#[repr(C)]
pub struct Spot {
    head: [u64; 2],
    meta: meta::SpotMeta,
    middle: [u64; 3],
    book: book::Book,
    reserved: [u64; 19],
    halted: BTreeSet<u64>,
}

#[repr(C)]
pub struct PriceBook([u64; 36]);

// Object-only boundary. No foreign call is linked or executed by this packet.
// The tests use their own Rust reader with the same three arguments.
#[cfg(not(test))]
unsafe extern "Rust" {
    safe fn ctx_lv(s: &Spot, pair: usize, books: &Vec<PriceBook>) -> u64;
}

#[cfg(test)]
mod fixture;
#[cfg(test)]
use fixture::ctx_lv;

impl book::Book {
    fn successor(&self, key: u64) -> Option<u64> {
        self.ids2.get(&key).copied()
    }

    fn record(&self, key: u64) -> Option<&book::Asset> {
        self.assets.get(&key)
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

#[inline(never)]
pub fn route(s: &Spot, k: usize, books: &Vec<PriceBook>) -> u64 {
    if k == 0 || suppressed(&s.book, k as u64) {
        return 0;
    }
    let m = &s.meta;
    let pairs = m.list(k);
    if let Some(direct) = m.direct(pairs) {
        return ctx_lv(s, direct, books);
    }
    let Some(&first) = pairs.first() else {
        return 0;
    };
    let mid = m.quote(first);
    let Some(other) = m.direct(m.list(mid)) else {
        return 0;
    };
    let a = ctx_lv(s, other, books);
    let b = ctx_lv(s, first, books);
    product::scaled_product_3c201e0(a, b, first, m)
}

// Retain the sibling map uses and a second integer width. This causes
// rustc to share the out-of-line standard library writer across map types.
#[cfg(not(test))]
#[inline(never)]
fn lookup_u32(map: &indexmap::IndexMap<u32, u64>, key: u32) -> Option<&u64> {
    map.get(&key)
}

#[cfg(not(test))]
fn main() {
    use std::hint::black_box;
    black_box(route as fn(&Spot, usize, &Vec<PriceBook>) -> u64);
    black_box(lookup_u32 as fn(&indexmap::IndexMap<u32, u64>, u32) -> Option<&u64>);
    black_box(book::other_asset as fn(&mut book::Book, u64) -> u64);
    black_box(book::other_id as fn(&mut book::Book, u64) -> u64);
    black_box(book::raw_id as fn(&book::Book, u64, u64) -> u64);
    black_box(book::raw_asset as fn(&book::Book, u64, u64) -> u64);
}
