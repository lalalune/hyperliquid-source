#![forbid(unsafe_code)]
//! Spot metadata fields used here.

use std::hint::black_box;

/// Token row (0x158 B stride).
#[repr(C)]
pub struct TokenInfo {
    pub pad00: [u64; 6],   // +0x00
    pub name: String,      // +0x30
    pub sz_decimals: u8,   // +0x48
    pub wei_decimals: u8,  // +0x49
    pub spots: Vec<usize>, // +0x50
    pub pad68: [u64; 30],  // +0x68
}

/// Spot pair row (32 B).
#[repr(C)]
pub struct SpotInfo {
    pub tokens: [usize; 2],
    pub rest: [u64; 2],
}

#[repr(C)]
pub struct SpotMeta {
    pub spot_infos: Vec<SpotInfo>,   // +0x00
    pub token_infos: Vec<TokenInfo>, // +0x18
    pub pad30: [u64; 3],             // +0x30
    pub outcomes: Outcomes,          // +0x48
}

/// Entry of the insertion-ordered outcome map (24 B).
#[repr(C)]
pub struct OutcomeEntry {
    pub hash: u64,
    pub token: usize, // +0x08
    pub value: u64,
}

#[repr(C)]
pub struct HashKeys(pub u64, pub u64);

/// Insertion-ordered map from a token number to its outcome.
#[repr(C)]
pub struct Outcomes {
    pub entries: Vec<OutcomeEntry>, // +0x00
    pub table: [u64; 4],            // +0x18
    pub keys: HashKeys,             // +0x38
}

impl SpotMeta {
    #[inline]
    pub fn token(&self, token: usize) -> &TokenInfo {
        self.token_infos.get(token).unwrap()
    }

    #[inline]
    pub fn spot(&self, spot: usize) -> &SpotInfo {
        &self.spot_infos[spot]
    }

    /// First spot of `base` whose quote token is `quote`.
    #[inline]
    pub fn find_spot(&self, base: usize, quote: usize) -> Option<usize> {
        self.token(base).spots.iter().copied().find(|&spot| self.spot(spot).tokens[1] == quote)
    }

    /// Boundary for the GOT slot `0x64e5050` (`0x421b2e0`, body not modelled).
    #[inline(never)]
    pub fn token_name(token: usize, meta: &SpotMeta) -> String {
        assert!(black_box(token) < 1 << 40);
        black_box(meta.token_infos.len());
        black_box(String::new())
    }
}

#[inline(never)]
pub fn anchor() {
    black_box(SpotMeta::token_name as fn(usize, &SpotMeta) -> String);
}
