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

/// Insertion-ordered map from a token number to its outcome (vendored indexmap 2.10.0).
pub type Outcomes = indexmap::IndexMap<usize, u64>;

impl SpotMeta {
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
