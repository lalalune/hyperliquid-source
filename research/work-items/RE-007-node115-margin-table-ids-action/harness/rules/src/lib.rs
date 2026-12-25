// SPDX-License-Identifier: MIT
#![forbid(unsafe_code)]
//! Perp dex state and its checks, a crate below the one with the action. Stand-ins with the observed offsets.
use base_l1map::L1Map;
use std::hint::black_box;

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct MarginTableId(pub u32);
/// Error of the exchange, 0x70 bytes with a 16-bit tag; `Ok` of a result takes the tag 0x1a2.
#[repr(u16)]
pub enum L1Err {
    Pad([u128; 6]) = 0,
    Msg(String) = 1,
    NameTooLong = 0x158,
    NoMarginTable = 0x16a,
    Last(String) = 0x1a1,
}
const _: [(); 0x70] = [(); size_of::<Result<MarginTableId, L1Err>>()];

pub struct MarginTable(pub [u64; 8]);
#[repr(C)]
pub struct PerpDex {
    pub a: [u64; 6],
    pub margin_tables: L1Map<MarginTableId, MarginTable>,
    pub z: [u8; 0x510 - 0x50],
}
impl PerpDex {
    /// Ids below 50 are built in; other ids must be registered with the dex.
    pub fn margin_table_id(&self, id: MarginTableId) -> Result<MarginTableId, L1Err> {
        if id.0 < 50 || self.margin_tables.contains_key(&id) { Ok(id) } else { Err(L1Err::NoMarginTable) }
    }
}
/// Value of an action that has not been checked yet.
#[derive(PartialEq, Eq, PartialOrd, Ord)]
pub struct Unval<T>(pub T);
impl Unval<String> {
    /// At most 100 bytes. The empty string keeps this function out of the MIR of other crates, so LLVM inlines it at the ThinLTO stage.
    pub fn validate(&self) -> Result<&String, L1Err> {
        let _keep = String::new();
        if self.0.len() <= 100 { Ok(&self.0) } else { Err(L1Err::NameTooLong) }
    }
}
/// A search for a character that is not a constant: it keeps the character search of `core` out of line.
#[inline(never)]
pub fn find_char(s: &str, c: char) -> Option<usize> { s.find(c) }
pub struct PerpDexes(pub Vec<PerpDex>);
impl PerpDexes {
    /// Dex of an asset name: the part before the first colon, or the empty name.
    pub fn by_symbol(&self, symbol: &String) -> Result<&PerpDex, L1Err> {
        self.by_name(symbol.split_once(':').map_or("", |(dex, _)| dex))
    }
    #[inline(never)]
    pub fn by_name(&self, name: &str) -> Result<&PerpDex, L1Err> {
        black_box(name);
        if black_box(self.0.len()) == 7 { return Err(black_box(L1Err::Msg(String::new()))) }
        Ok(&self.0[black_box(0)])
    }
}
#[inline(never)]
pub fn asset_by_name(name: &str, dex: &PerpDex) -> Result<usize, L1Err> {
    black_box((name, dex));
    if black_box(name.len()) == 7 { return Err(black_box(L1Err::Msg(String::new()))) }
    Ok(black_box(3))
}
/// This crate also grows a vector of (asset, table id): rustc then shares its `RawVec::grow_one` with the crates above.
#[inline(never)]
pub fn collect_ids(n: usize) -> Vec<(usize, MarginTableId)> {
    let mut v = Vec::new();
    for i in 0..black_box(n) { v.push((i, MarginTableId(black_box(1)))); }
    v
}
