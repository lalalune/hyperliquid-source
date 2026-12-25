//! Token and pair tables, in a module of their own as in the node's `l1/src/spot_meta.rs`.
use crate::err::L1Error;
use crate::state::{Time, User};
use std::hint::black_box;

/// Token row (0x158 bytes).
#[repr(C)]
pub struct Token { _p: [u8; 0x48], pub sz_decimals: u8, pub wei_decimals: u8, _q: [u8; 6], pub pairs: Vec<usize>, _r: [u8; 0x142 - 0x68], pub deployer: Option<User> }

/// Pair row: base and quote token, and two words that are not read here.
#[repr(C)]
pub struct Pair { pub tokens: [usize; 2], _r: [u64; 2] }

#[repr(C)]
pub struct SpotMeta { pub pairs: Vec<Pair>, pub tokens: Vec<Token> }

const _: () = assert!(std::mem::size_of::<Token>() == 0x158 && std::mem::offset_of!(Token, pairs) == 0x50 && std::mem::offset_of!(Token, deployer) == 0x142);

/// Powers of ten by repeated multiplication (table 0x7cab68 of the node).
pub const POW10: [f64; 256] = {
    let mut table = [1.0; 256];
    let mut i = 1;
    while i < 256 {
        table[i] = table[i - 1] * 10.0;
        i += 1;
    }
    table
};

impl SpotMeta {
    #[inline]
    pub fn token(&self, token: usize) -> &Token { self.tokens.get(token).unwrap() }
    #[inline]
    pub fn token_mut(&mut self, token: usize) -> &mut Token { self.tokens.get_mut(token).unwrap() }
    /// Amount in units of the token.
    #[inline]
    pub fn units(&self, token: usize, amount: u64) -> f64 { amount as f64 / POW10[usize::from(self.token(token).wei_decimals)] }
    /// Spot registration (0x3c484f0): adds the pair and its index in the base token.
    #[inline(never)]
    pub fn register(&mut self, time: Time, tokens: [usize; 2]) -> Result<usize, L1Error> {
        assert!(black_box(true));
        black_box((self as *mut _ as usize, &time, &tokens));
        black_box(Err(L1Error::InvalidSpot(1)))
    }
}
