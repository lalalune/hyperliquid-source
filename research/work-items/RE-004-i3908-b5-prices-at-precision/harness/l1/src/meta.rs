#![forbid(unsafe_code)]
//! Price precision of spot pairs (`l1/src/spot_meta.rs`) and perp assets
//! (`l1/src/perp_meta.rs`).

/// Spot pair row (32 B): `[base_token, quote_token]` at `+0x00..+0x10`.
#[repr(C)]
pub struct SpotInfo {
    pub tokens: [usize; 2],
    pub rest: [u64; 2],
}

/// Token row (0x158 B stride).
#[repr(C)]
pub struct TokenInfo {
    pub pad00: [u64; 6],           // +0x00
    pub name: String,              // +0x30
    pub sz_decimals: u8,           // +0x48
    pub wei_decimals: u8,          // +0x49
    pub pad4a: [u8; 0x158 - 0x4a], // +0x4a
}

#[repr(C)]
pub struct SpotMeta {
    pub spot_infos: Vec<SpotInfo>,   // +0x00
    pub token_infos: Vec<TokenInfo>, // +0x18
}

/// Perp asset row (32 B).
#[repr(C)]
pub struct PerpInfo {
    pub name: String,    // +0x00
    pub word18: u32,     // +0x18
    pub byte1c: u8,      // +0x1c
    pub sz_decimals: u8, // +0x1d
    pub pad1e: [u8; 2],
}

#[repr(C)]
pub struct PerpMeta {
    pub infos: Vec<PerpInfo>, // +0x00
    pub pad18: [u64; 7],
    pub pdi: usize, // +0x50
}
