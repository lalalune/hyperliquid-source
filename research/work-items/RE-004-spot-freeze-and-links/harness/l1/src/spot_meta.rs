//! Token metadata.
use crate::User;
use base::L1Map;
use std::collections::BTreeSet;

#[repr(C)]
pub struct TokenInfo {
    pub a: [u64; 2],
    pub frozen: Option<BTreeSet<User>>,
    pub b: [u64; 3],
    pub sz_decimals: u8,
    pub wei_decimals: u8,
    pub spots: Vec<usize>,
    pub c: [u8; 0xda],
    pub deployer: Option<User>,
}

#[repr(C)]
pub struct Spot {
    pub tokens: [usize; 2],
    pub b: [u64; 2],
}

#[repr(C)]
pub struct SpotMeta {
    pub spots: Vec<Spot>,
    pub tokens: Vec<TokenInfo>,
    pub a: [u64; 3],
    pub outcomes: [u64; 0x48],
    pub scales: L1Map<usize, u64>,
    pub b: [u64; 8],
    pub flags: L1Map<usize, QuoteStatus>,
    pub c: [u64; 4],
    pub more: BTreeSet<usize>,
    pub d: [u64; 4],
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u8)]
pub enum QuoteStatus {
    Candidate,
    Enabled,
    Aligned,
}

impl SpotMeta {
    #[inline]
    pub fn token_mut(&mut self, token: usize) -> Option<&mut TokenInfo> {
        if token == 0 {
            None
        } else {
            self.tokens.get_mut(token)
        }
    }
    #[inline]
    pub fn flag(&self, token: usize) -> Option<QuoteStatus> {
        self.flags.get(&token).copied()
    }
}
