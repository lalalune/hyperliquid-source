//! Spot tokens and their prices.
use crate::qtys::Ntl;
use val_base::NATIVE;

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct User(pub [u8; 20]);

#[repr(C)]
pub struct Token { before: [u64; 6], pub name: String, after: [u64; 34] }
pub struct Pairs([u64; 3]);
pub struct Books([u64; 4]);

#[repr(C)]
pub struct Spot {
    pub staked: Option<usize>,
    pairs: Pairs,
    tokens: Vec<Token>,
}

unsafe extern "Rust" {
    fn price(spot: &Spot, token: usize, books: &Books) -> u64;
    fn quote(amount: u64, token: usize, price: u64, up: bool, pairs: &Pairs) -> Option<u64>;
}

impl Spot {
    fn token(&self, token: usize) -> &Token {
        self.tokens.get(token).unwrap()
    }

    /// Value of an amount of one token. A token without a deep market counts up to a limit.
    #[inline]
    pub fn value(&self, token: usize, amount: u64, books: &Books) -> Ntl {
        if token == 0 {
            return Ntl(amount / 100);
        }
        let price = unsafe { price(self, token, books) };
        if price == 0 {
            return Ntl(0);
        }
        let value = unsafe { quote(amount, token, price, false, &self.pairs) }.unwrap_or(0);
        if token == 1 || self.token(token).name == *NATIVE { Ntl(value) } else { Ntl(value.min(10_000_000_000_000_000)) }
    }
}

const _: () = {
    use std::mem::{offset_of, size_of};
    assert!(size_of::<Token>() == 0x158);
    assert!(offset_of!(Token, name) == 0x30);
    assert!(offset_of!(Spot, pairs) == 0x10);
    assert!(offset_of!(Spot, tokens) == 0x28);
};
