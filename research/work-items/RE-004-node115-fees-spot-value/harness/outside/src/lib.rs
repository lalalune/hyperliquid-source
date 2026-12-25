//! Call boundaries outside the state crate. The bodies of the calls are placeholders; only types and linkage matter.
#![forbid(unsafe_code)]
use std::{hint::black_box, panic::Location};

#[repr(C)]
pub struct Token {
    head: [u64; 6],
    pub name: String,
    tail: [u64; 0x22],
}
const _: () = assert!(size_of::<Token>() == 0x158);

#[repr(C)]
pub struct Meta {
    pub markets: Vec<[u64; 4]>,
    pub tokens: Vec<Token>,
}
impl Meta {
    #[inline]
    pub fn token(&self, token: usize) -> &Token {
        self.tokens.get(token).unwrap()
    }
}

/// `0x4524e40`: records an arithmetic overflow and returns.
#[inline(never)]
pub fn overflow(kind: u8, at: &'static Location<'static>) {
    black_box((kind, at));
}

pub struct Prices(pub [u64; 4]);
pub struct Price(pub u64);

/// `0x3bf61d0`: spot price of a token against the settlement token.
#[inline(never)]
pub fn token_price<'a>(clearinghouse: &'a [u8; 0x10], token: usize, prices: &'a Prices) -> Option<&'a Price> {
    black_box((clearinghouse, token));
    black_box(Some(Price(prices.0[0]))).map(|_| black_box(&Price(1)))
}

/// `0x434f790`: value of a token amount at a price.
#[inline(never)]
pub fn token_value(amount: u64, token: usize, price: &Price, round_up: bool, meta: &Meta) -> Option<u64> {
    black_box((amount, token, price.0, round_up, meta));
    black_box(Some(1))
}
