// SPDX-License-Identifier: MIT
//! Error layout and mode-2 scaling adapted from RE-004-i3908-p02p-perp-price-candidate.
//! Only the tags constructed below have semantics in this probe.
#[repr(u16)]
#[derive(Debug)]
pub enum L1Err {
    Units = 172,
    BadPx = 173,
    TooLong = 0x158,
    Float = 176,
    Pad([u128; 6]) = 0,
    Msg1(String) = 1,
    List2(Vec<String>) = 2,
    Dyn3(Box<dyn std::any::Any + Send>) = 3,
    Msg4(String) = 4,
    List5(Vec<String>) = 5,
    Dyn6(Box<dyn std::any::Any + Send>) = 6,
    Msg7(String) = 7,
    List8(Vec<String>) = 8,
    Dyn9(Box<dyn std::any::Any + Send>) = 9,
    Msg10(String) = 10,
    List11(Vec<String>) = 11,
    Dyn12(Box<dyn std::any::Any + Send>) = 12,
    Msg13(String) = 13,
    List14(Vec<String>) = 14,
    Dyn15(Box<dyn std::any::Any + Send>) = 15,
    Msg16(String) = 16,
    List17(Vec<String>) = 17,
    Dyn18(Box<dyn std::any::Any + Send>) = 18,
    Msg19(String) = 19,
    List20(Vec<String>) = 20,
    Dyn21(Box<dyn std::any::Any + Send>) = 21,
    Msg22(String) = 22,
    List23(Vec<String>) = 23,
    Dyn24(Box<dyn std::any::Any + Send>) = 24,
    Two25 {
        a: String,
        b: String,
    } = 25,
    Three26 {
        a: String,
        b: Vec<u64>,
        c: String,
    } = 26,
    Pair27(Box<(String, Vec<String>)>) = 27,
    Deep28(Vec<Vec<u64>>) = 28,
    Wide30 {
        n: u64,
        a: Vec<u32>,
        b: Option<String>,
    } = 30,
    Opt31 {
        n: [u64; 4],
        a: Option<Box<[u64; 9]>>,
        b: String,
    } = 31,
    Blocked = 0x1d,
    ZeroSize = 0x62,
    UnknownAsset(u64) = 0x64,
    UnknownAssetName(String) = 0x68,
    NoLimit = 0x6a,
    OverLimit = 0x6b,
    UnknownSpot = 0x75,
    UnknownTokenId = 0xfa,
    UnknownOutcome = 0xfc,
    NoDex = 0x156,
    Flagged = 0x103,
    Pairs {
        text: String,
        pairs: Vec<(u64, u64)>,
    } = 0x105,
    Static(&'static str) = 0xee,
    ZeroAmount = 0x172,
    CannotSpend = 0x18f,
    TokenRefused = 0x192,
    Mode(u8) = 0x193,
    TokenClosed = 0x195,
    Last = 0x1a1,
}

use rust_decimal::prelude::{FromPrimitive, ToPrimitive};
pub use rust_decimal::Decimal as Dec;
const MAX_DECIMALS: u8 = 6;

#[repr(C)]
pub struct Asset {
    name: String,
    prefix: [u8; 5],
    decimals: u8,
    tail: [u8; 2],
}
#[repr(C)]
pub struct Meta {
    assets: Vec<Asset>,
    pad: [u64; 7],
    dex: u64,
}
#[path = "../RE-004-i3908-p02p-perp-price-candidate/l1/src/perp_meta.rs"]
mod perp_meta;

#[path = "../RE-004-i3908-b2-asset-lookups/harness/l1/src/asset/pdi.rs"]
mod pdi;

#[inline(never)]
pub fn lookup(name: &str, dex: &Meta) -> Result<usize, L1Err> {
    for (i, asset) in dex.assets.iter().enumerate() {
        let encoded = pdi::encode(dex.dex as usize, i);
        if name == asset.name {
            return Ok(encoded);
        }
    }
    Err(L1Err::UnknownAssetName(name.to_string()))
}

#[inline(never)]
pub fn decimal(text: &str) -> Result<Dec, L1Err> {
    if let Ok(value) = Dec::from_str_exact(text) {
        return Ok(value);
    }
    text.parse::<f64>()
        .ok()
        .and_then(Dec::from_f64)
        .ok_or(L1Err::Float)
}

#[inline(never)]
pub fn scaled(value: &Dec, mode: u8, places: u8) -> Result<u64, L1Err> {
    assert_eq!(mode, 2);
    let factor = 10u64.checked_pow(places.into()).ok_or(L1Err::Units)?;
    value
        .checked_mul(Dec::from(factor))
        .ok_or(L1Err::Units)?
        .round()
        .to_u64()
        .filter(|&u| u < i64::MAX as u64)
        .ok_or(L1Err::Units)
}

#[cold]
fn too_long() -> L1Err {
    L1Err::TooLong
}
#[inline]
pub fn price_text(s: &String) -> Result<&String, L1Err> {
    let _keep = String::new();
    if s.len() <= 100 {
        Ok(s)
    } else {
        Err(too_long())
    }
}

impl Meta {
    #[inline]
    pub fn precision(&self, asset: usize) -> u8 {
        self.price_decimals(asset as u64)
    }
}

#[cfg(probe_test)]
pub fn main_dex() -> Meta {
    let assets = [("A", 0), ("B", 2), ("C", 6), (&"π".repeat(50), 4)]
        .into_iter()
        .map(|(name, decimals)| Asset {
            name: name.into(),
            decimals,
            prefix: [0; 5],
            tail: [0; 2],
        })
        .collect();
    Meta {
        assets,
        pad: [0; 7],
        dex: 0,
    }
}

#[cfg(probe_test)]
pub fn overflowing_dex() -> Meta {
    let mut meta = main_dex();
    meta.dex = u64::MAX;
    meta
}
