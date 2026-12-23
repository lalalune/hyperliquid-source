#![forbid(unsafe_code)]
//! Spot metadata fields used here.

use std::collections::BTreeSet;

pub type User = [u8; 20];

/// Token row (0x158 B stride).
#[repr(C)]
pub struct TokenInfo {
    pub pad00: [u64; 10],      // +0x00
    pub spots: Vec<usize>,     // +0x50
    pub pad68: [u64; 19],      // +0x68
    pub users: BTreeSet<User>, // +0x100
    pub pad118: [u64; 8],      // +0x118
}

#[repr(C)]
pub struct SpotMeta {
    pub spot_infos: Vec<[usize; 4]>, // +0x00
    pub token_infos: Vec<TokenInfo>, // +0x18
    pub pad30: [u64; 51],            // +0x30
    pub first_token: usize,          // +0x1c8
    pub pad1d0: [u64; 6],            // +0x1d0
    pub quotes: BTreeSet<usize>,     // +0x200
}

impl SpotMeta {
    #[inline]
    pub fn token(&self, token: usize) -> &TokenInfo {
        crate::spot_meta::token(&self.token_infos, token)
    }

    pub fn token_mut(&mut self, token: usize) -> &mut TokenInfo {
        crate::spot_meta::token_mut(&mut self.token_infos, token)
    }

    #[inline]
    pub fn pairs_only_with(&self, token: usize, quote: usize) -> bool {
        token >= self.first_token && {
            let spots = &self.token(token).spots;
            spots.len() <= 1 && spots.first().is_none_or(|&spot| self.spot(spot)[1] == quote)
        }
    }

    #[inline]
    pub fn spot(&self, spot: usize) -> &[usize; 4] {
        crate::spot_meta::spot(&self.spot_infos, spot)
    }
}
