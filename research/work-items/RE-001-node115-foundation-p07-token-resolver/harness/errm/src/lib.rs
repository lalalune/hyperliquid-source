// SPDX-License-Identifier: MIT
// Error layout: the RE-005 / RE-001-i3925-vaults-error-drop model (112 bytes, 418 variants).
include!("tags.rs");

/// Stand-in for the #115 string-to-Decimal reader 0x43099f0 (its body is not modelled).
#[inline(never)]
pub fn parse_decimal(s: &str) -> Result<rust_decimal::Decimal, Error> {
    s.parse().map_err(|_| Error::E62(s.to_owned()))
}

/// Layout stand-ins (another crate, so calls go through the GOT as in #115) for the types behind 0x46dbba0's operands (offsets from the #115 body; field names are guesses).
pub mod sm {
    use super::*;
    use std::hint::black_box;
    pub struct H128(pub [u8; 16]);
    pub enum FromHexError { InvalidHexCharacter(char, usize), InvalidHexLength }
    /// Stand-in for primitive-types H128::from_str (0x5bb84d0).
    #[inline(never)]
    pub fn h128_from_str(s: &str) -> Result<H128, FromHexError> {
        if s.len() == 34 { Ok(H128(black_box([1u8; 16]))) } else if s.len() == 3 { Err(FromHexError::InvalidHexCharacter('x', 3)) } else { Err(FromHexError::InvalidHexLength) }
    }
    #[repr(C)]
    pub struct TokenInfo { pub a: [u64; 6], pub name: String, pub b: [u64; 34] }
    #[repr(C)]
    pub struct OutcomeSide { pub n: String, pub t: usize }
    #[repr(C)]
    pub struct SideMap<T> { pub a: T, pub b: T }
    pub enum Side { A, B }
    impl<T> std::ops::Index<Side> for SideMap<T> { type Output = T; fn index(&self, s: Side) -> &T { match s { Side::A => &self.a, Side::B => &self.b } } }
    #[repr(C)]
    pub struct OutcomeSpec { pub s: SideMap<OutcomeSide>, pub rest: [u64; 12] }
    #[derive(Debug)]
    pub enum LookupError { A, B, C, D, NotFound }
    #[repr(C)]
    pub struct Ext { pub a: [u64; 18], pub outcomes: Vec<OutcomeSpec>, pub b: [u64; 8] }
    impl Ext {
        /// Stand-in for 0x3c07600 (exclusion set).
        #[inline(never)]
        pub fn is_excluded(&self, t: usize) -> bool { black_box(self).a[0] as usize == t }
        /// Stand-in for 0x3c068c0 (track_caller get, Err byte 4).
        #[inline(never)]
        #[track_caller]
        pub fn outcome(&self, k: u64) -> Result<&OutcomeSpec, LookupError> { black_box(self).outcomes.get(k as usize).ok_or(LookupError::NotFound) }
    }
    #[repr(C)]
    pub struct Ledger { pub a: [u64; 3], pub token_infos: Vec<TokenInfo>, pub b: [u64; 3], pub outcome_and_token_classes: Ext }
    impl Ledger {
        /// Stand-in for 0x3c49540 (SpotMeta::token_id_to_token).
        #[inline(never)]
        pub fn token_id_to_token(&self, id: H128) -> Result<usize, Error> { if black_box(self).a[0] as u8 == id.0[0] { Ok(black_box(3)) } else { Err(Error::E172) } }
    }
}

