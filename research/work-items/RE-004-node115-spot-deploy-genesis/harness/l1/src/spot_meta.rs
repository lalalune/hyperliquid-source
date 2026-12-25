//! Token and pair tables, in a module of their own as in the node's `l1/src/spot_meta.rs`.
/// Token row (0x158 bytes).
#[repr(C)]
pub struct Token { _p: [u8; 0x49], pub wei_decimals: u8, _q: [u8; 6], pub pairs: Vec<usize>, _r: [u8; 0x158 - 0x68] }
/// Pair row: two tokens and two words that are not read here.
#[repr(C)]
pub struct Pair { pub tokens: [usize; 2], _r: [u64; 2] }
#[repr(C)]
pub struct SpotMeta { pub pairs: Vec<Pair>, pub tokens: Vec<Token> }
const _: [(); 0x158] = [(); std::mem::size_of::<Token>()];
const _: [(); 0x50] = [(); std::mem::offset_of!(Token, pairs)];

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
    /// Amount in units of the token.
    #[inline]
    pub fn units(&self, token: usize, amount: u64) -> f64 { amount as f64 / POW10[usize::from(self.token(token).wei_decimals)] }
    /// Pairs of a token that are quoted in token 0.
    #[inline]
    pub fn quoted(&self, token: usize) -> impl Iterator<Item = usize> + '_ { self.token(token).pairs.iter().copied().filter(|&pair| self.pairs[pair].tokens[1] == 0) }
    #[inline]
    pub fn quote(&self, pair: usize) -> usize { self.pairs[pair].tokens[1] }
}
