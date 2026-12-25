// SPDX-License-Identifier: MIT
#![forbid(unsafe_code)]
//! Spot metadata and the checks of action values, a crate below the one with the action. Stand-ins with the observed offsets.
use base_l1map::L1Map;
use std::hint::black_box;

pub use clearing::*;
pub use err::L1Err;

/// Value of an action that has not been checked yet.
#[derive(PartialEq, Eq, PartialOrd, Ord)]
pub struct Unval<T>(pub T);
impl Unval<String> {
    /// At most 100 bytes. The empty string keeps this function out of the MIR of other crates, so LLVM inlines it at the ThinLTO stage.
    pub fn validate(&self) -> Result<&String, L1Err> {
        let _keep = String::new();
        if self.0.len() <= 100 { Ok(&self.0) } else { Err(L1Err::TooLong) }
    }
}
impl<K, V> Unval<L1Map<K, V>> {
    /// At most 10,000 rows; the checked map.
    pub fn validate(self) -> Result<L1Map<K, V>, L1Err> {
        let _keep = String::new();
        if self.0.len() <= 10_000 { Ok(self.0) } else { Err(L1Err::TooLong) }
    }
}
/// Name of a spot token that has not been checked yet.
pub struct TokenName(pub String);
/// The checked name, if there is one.
pub fn checked_name(name: &Option<TokenName>) -> Result<Option<&String>, L1Err> {
    let _keep = String::new();
    name.as_ref().map(|n| check_token_name(&n.0).map(|()| &n.0)).transpose()
}
/// Stand-in for 0x4308890. It can unwind, which the caller's code shows.
#[inline(never)]
pub fn check_token_name(name: &String) -> Result<(), L1Err> {
    if black_box(name.len()) == 9 { panic!("name") }
    if black_box(name).len() == 7 { return Err(black_box(L1Err::Msg(String::new()))) }
    Ok(())
}
/// Stand-in for 0x421a8b0.
#[inline(never)]
pub fn asset_by_name(name: &str, dex: &PerpDex) -> Result<usize, L1Err> {
    black_box((name, dex));
    if black_box(name.len()) == 9 { panic!("asset") }
    if black_box(name.len()) == 7 { return Err(black_box(L1Err::Msg(String::new()))) }
    Ok(black_box(3))
}
/// Token row, 0x158 bytes: name at +0x30, spot pairs with this token at +0x50.
#[repr(C)]
pub struct Token { a: [u64; 6], pub name: String, b: u64, pub spots: Vec<usize>, z: [u8; 0x158 - 0x68] }
/// Spot pair, 32 bytes: base and quote token.
#[repr(C)]
pub struct Pair { pub tokens: [usize; 2], z: [u64; 2] }
#[repr(C)]
pub struct SpotMeta { pub pairs: Vec<Pair>, pub tokens: Vec<Token> }
impl SpotMeta {
    /// Stand-in for 0x3c49e70. It can unwind, which the caller's register allocation shows.
    #[inline(never)]
    pub fn special(&self, spot: usize) -> bool {
        black_box((self, spot));
        if black_box(spot) == 7 { panic!("spot") }
        black_box(false)
    }
    /// Second user of the error's drop glue in this unit.
    pub fn pair(&self, i: usize) -> Result<&Pair, L1Err> { self.pairs.get(i).ok_or(L1Err::NoSpot) }
    /// Index of the token with this name.
    pub fn token_by_name(&self, name: &String) -> Result<usize, L1Err> {
        (0..self.tokens.len()).zip(self.tokens.iter()).find(|(_, t)| t.name == *name).map(|(i, _)| i).ok_or(L1Err::NoToken)
    }
}
