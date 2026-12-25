//! Token metadata.
use crate::qtys::{POW10, Px};
use base::L1Map;
use std::collections::BTreeSet;

#[repr(C)]
pub struct TokenInfo {
    pub a: [u64; 9],
    pub sz_decimals: u8,
    pub wei_decimals: u8,
    pub b: [u8; 270],
}

#[repr(C)]
pub struct SpotMeta {
    pub spots: Vec<[u64; 4]>,
    pub tokens: Vec<TokenInfo>,
    pub a: [u64; 75],
    pub scales: L1Map<usize, Px>,
    pub b: [u64; 8],
    pub flags: L1Map<usize, u8>,
    pub c: [u64; 4],
    pub more: BTreeSet<usize>,
}

fn info(tokens: &[TokenInfo], i: usize) -> &TokenInfo {
    tokens.get(i).unwrap()
}

impl SpotMeta {
    /// Price decimals of a token against token 0.
    pub fn decimals(&self, token: usize) -> u8 {
        info(&self.tokens, 0).wei_decimals - info(&self.tokens, token).sz_decimals
    }

    #[inline]
    pub fn flag(&self, token: usize) -> Option<u8> {
        self.flags.get(&token).copied()
    }

    /// Tokens of status zero.
    #[inline]
    pub fn quotes(&self) -> Vec<usize> {
        self.flags
            .iter()
            .filter(|(_, x)| **x == 0)
            .map(|(k, _)| *k)
            .collect()
    }

    /// Stands for 0x3c49220, which has its own packet.
    #[inline(never)]
    pub fn token_scale(&self, token: usize, x: u64) -> u64 {
        std::hint::black_box((self as *const Self, token, x)).2
    }

    #[inline]
    pub fn decimals_px(px: Px, decimals: u8) -> f64 {
        px.0.get() as f64 / POW10[decimals as usize]
    }
}
