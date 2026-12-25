#![forbid(unsafe_code)]
//! Metadata, prices and call boundaries for the total value of a user's spot balances. MIT.
use std::hint::black_box;
use std::num::NonZeroU64;
use std::panic::Location;

/// Token row (0x158 B).
#[repr(C)]
pub struct Token {
    pub prefix: [u64; 6],
    pub name: String,
    pub tail: [u8; 0x158 - 0x48],
}

#[repr(C)]
pub struct Meta {
    pub spots: Vec<[u64; 4]>,
    pub tokens: Vec<Token>,
}

/// First fields of the ledger.
#[repr(C)]
pub struct Head {
    pub words: [u64; 2],
    pub meta: Meta,
}

/// Price per token; only passed on by the rebuilt function.
pub struct Prices(pub Vec<u64>);

/// Boundary for the overflow sink `0x4524e40`.
#[inline(never)]
pub fn alert(kind: u32, at: &'static Location<'static>) {
    black_box((kind, at));
}

/// Boundary for `0x3bf61d0`: the price of a token.
#[inline(never)]
pub fn price(ledger: &Head, token: usize, prices: &Prices) -> Option<NonZeroU64> {
    black_box(ledger);
    prices.0.get(token).copied().and_then(NonZeroU64::new)
}

/// Boundary for `0x434f790`: the value of an amount.
#[inline(never)]
pub fn value(amount: u64, _token: usize, price: NonZeroU64, up: bool, meta: &Meta) -> Option<u64> {
    black_box((up, meta));
    amount.checked_mul(price.get())
}
