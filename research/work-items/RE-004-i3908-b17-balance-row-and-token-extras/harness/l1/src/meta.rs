#![forbid(unsafe_code)]
//! Spot metadata fields used here.

use std::hint::black_box;

/// Optional per-token record (0x48 B), capacity niche first.
#[repr(C)]
pub struct Extra {
    pub name: String,
    pub rest: [u64; 6],
}

/// Token row (0x158 B stride).
#[repr(C)]
pub struct TokenInfo {
    pub pad00: [u64; 9],      // +0x00
    pub sz_decimals: u8,      // +0x48
    pub wei_decimals: u8,     // +0x49
    pub pad50: [u64; 6],      // +0x50
    pub extra: Option<Extra>, // +0x80
    pub padc8: [u64; 18],     // +0xc8
}

#[repr(C)]
pub struct Outcomes(pub [u64; 8]);

#[derive(Clone, Copy)]
#[repr(u8)]
pub enum OutcomeSide {
    Yes,
    No,
}

/// Class of a token, as returned by the lookup at `0x3c07600`.
#[derive(Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum TokenClass {
    Plain = 0,
    One = 1,
    Two = 2,
}

/// One-byte error payload, as stored by the lookup at `+0x00`.
#[derive(Clone, Copy)]
#[repr(u8)]
pub enum LookupErr {
    Two = 2,
    Four = 4,
}

impl Outcomes {
    /// Boundary for the GOT slot `0x64e4ec8` (body not modelled).
    #[inline(never)]
    pub fn class_of(&self, token: usize) -> TokenClass {
        black_box((self as *const Self as usize, token));
        black_box(TokenClass::Plain)
    }

    /// Boundary for the GOT slot `0x64e5a60` (body not modelled).
    #[inline(never)]
    pub fn side_of(&self, token: usize) -> Result<Option<(u64, OutcomeSide)>, LookupErr> {
        black_box((self as *const Self as usize, token));
        black_box(Ok(None))
    }
}

impl Extra {
    /// Boundary for the GOT slot `0x64e4dd8` (body not modelled).
    #[inline(never)]
    pub fn copy(&self) -> Extra {
        black_box(self as *const Self as usize);
        black_box(Extra { name: String::new(), rest: [0; 6] })
    }
}

#[repr(C)]
pub struct SpotMeta {
    pub spot_infos: Vec<[usize; 4]>, // +0x00
    pub token_infos: Vec<TokenInfo>, // +0x18
    pub pad30: [u64; 3],             // +0x30
    pub outcomes: Outcomes,          // +0x48
}

impl SpotMeta {
    #[inline]
    pub fn token(&self, token: usize) -> &TokenInfo {
        crate::spot_meta::token(&self.token_infos, token)
    }
}

#[inline(never)]
pub fn anchor() {
    black_box(Outcomes::class_of as fn(&Outcomes, usize) -> TokenClass);
    black_box(Outcomes::side_of as fn(&Outcomes, usize) -> Result<Option<(u64, OutcomeSide)>, LookupErr>);
    black_box(Extra::copy as fn(&Extra) -> Extra);
}
