// Independently authored MIT reconstruction; node #115, 0x3c48800.
#[path="search.rs"]
mod lookup_search;
use std::collections::{BTreeMap, VecDeque};
pub enum Prices { Ring(VecDeque<(usize,u64)>), Tree(BTreeMap<usize,u64>) }
#[repr(C)]
pub struct Meta { pub opaque: [u8;0x288], pub prices: Prices }
// ABI test hook only; this is NOT the target fallback implementation.
#[inline(never)]
pub fn fallback(meta: &Meta, token: usize) -> u64 { std::hint::black_box((meta,token)); std::hint::black_box(token as u64 ^ 0xfedcba9876543210) }
#[unsafe(no_mangle)]
#[inline(never)]
pub fn price_lookup(meta: &Meta, token: usize) -> u64 {
    let found = match &meta.prices {
        Prices::Ring(rows) => lookup_search::search(rows, &token).ok()
            .and_then(|index| rows.get(index)).map(|row| &row.1),
        Prices::Tree(rows) => rows.get(&token),
    };
    found.copied().unwrap_or_else(|| fallback(meta,token))
}
