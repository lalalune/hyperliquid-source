// SPDX-License-Identifier: MIT
//! Spot tokens and pairs; only the fields that the compared functions read are named.
#[repr(C)]
pub struct Pair {
    pub base: u64,
    pub quote: u64,
    pub rest: [u64; 2],
}

/// 0x158 bytes.
#[repr(C)]
pub struct TokenInfo {
    pub head: [u64; 9],
    pub sz_decimals: u8,
    pub wei_decimals: u8,
    pub spots: Vec<u64>,
    pub tail: [u64; 30],
}

#[repr(C)]
pub struct SpotMeta {
    pub universe: Vec<Pair>,
    pub tokens: Vec<TokenInfo>,
}

impl SpotMeta {
    pub fn token(&self, token: u64) -> &TokenInfo {
        self.tokens.get(token as usize).unwrap()
    }
    /// The first pair of a token that is quoted in token 0 (USDC).
    pub fn usdc_pair(&self, token: u64) -> Option<&Pair> {
        self.token(token).spots.iter().map(|s| &self.universe[*s as usize]).find(|p| p.quote == 0)
    }
    pub fn px_decimals(&self, pair: &Pair) -> u8 {
        self.token(pair.quote).wei_decimals - self.token(pair.base).sz_decimals
    }
}
