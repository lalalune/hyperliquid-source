//! Spot metadata fields used here.

use std::hint::black_box;
use std::num::NonZeroU64;

/// Token row (0x158 B stride).
#[repr(C)]
pub struct TokenInfo {
    pub pad00: [u64; 9],           // +0x00
    pub sz_decimals: u8,           // +0x48
    pub wei_decimals: u8,          // +0x49
    pub pad4a: [u8; 0x158 - 0x4a], // +0x4a
}

const TEN: NonZeroU64 = NonZeroU64::new(10).unwrap();

impl TokenInfo {
    fn factor(&self) -> Option<NonZeroU64> {
        let exponent = self.wei_decimals.checked_sub(self.sz_decimals)?;
        TEN.checked_pow(exponent.into())
    }

    /// Wei per size unit.
    pub fn wei_per_sz(&self) -> NonZeroU64 {
        crate::spot_meta::wei_per_sz(self.factor())
    }
}

#[derive(Clone, Copy)]
#[repr(u8)]
pub enum OutcomeSide {
    Yes,
    No,
}

/// One-byte error payload, as stored by the lookup at `+0x00`.
#[derive(Clone, Copy)]
#[repr(u8)]
pub enum LookupErr {
    Two = 2,
    Four = 4,
}

#[repr(C)]
pub struct Outcomes(pub [u64; 9]);

impl Outcomes {
    /// Boundary for the GOT slot `0x64e5a60` (body not modelled).
    #[inline(never)]
    pub fn side_of(&self, token: usize) -> Result<Option<(u64, OutcomeSide)>, LookupErr> {
        black_box((self as *const Self as usize, token));
        black_box(Ok(None))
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
    pub fn token(&self, token: usize) -> &TokenInfo {
        crate::spot_meta::token(&self.token_infos, token)
    }
}

#[inline(never)]
pub fn anchor() {
    black_box(Outcomes::side_of as fn(&Outcomes, usize) -> Result<Option<(u64, OutcomeSide)>, LookupErr>);
}
