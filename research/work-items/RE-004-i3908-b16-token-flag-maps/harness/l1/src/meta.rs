#![forbid(unsafe_code)]
//! Spot metadata fields used here.

pub type User = [u8; 20];

/// Token row (0x158 B stride).
#[repr(C)]
pub struct TokenInfo {
    pub pad00: [u64; 9],   // +0x00
    pub sz_decimals: u8,   // +0x48
    pub wei_decimals: u8,  // +0x49
    pub spots: Vec<usize>, // +0x50
    pub pad68: [u64; 30],  // +0x68
}

#[repr(C)]
pub struct SpotMeta {
    pub spot_infos: Vec<[usize; 4]>, // +0x00
    pub token_infos: Vec<TokenInfo>, // +0x18
}

impl SpotMeta {
    #[inline]
    pub fn token(&self, token: usize) -> &TokenInfo {
        crate::spot_meta::token(&self.token_infos, token)
    }

    #[inline]
    pub fn spot(&self, spot: usize) -> &[usize; 4] {
        crate::spot_meta::spot(&self.spot_infos, spot)
    }
}
