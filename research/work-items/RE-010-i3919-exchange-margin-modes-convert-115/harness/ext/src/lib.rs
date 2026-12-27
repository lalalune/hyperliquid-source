#![forbid(unsafe_code)]
#![allow(dead_code)]

use std::hint::black_box;

#[repr(u16)]
pub enum L1Error {
    Pad([u128; 6]) = 0,
    UnknownCoin(String) = 0x68,
    Custom(String) = 0xf0,
    CapTooLarge = 0x154,
    UnknownDex = 0x156,
    TooLong = 0x158,
    Last(String) = 0x1a1,
}

#[repr(u8)]
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum MarginMode {
    Normal = 0,
    NoCross = 1,
    StrictIsolated = 2,
}

#[derive(PartialEq, Eq, PartialOrd, Ord)]
pub struct Unval<T>(pub T);

impl Unval<String> {
    pub fn validate(&self) -> Result<&String, L1Error> {
        let _keep = String::new();
        if self.0.len() <= 100 {
            Ok(&self.0)
        } else {
            Err(L1Error::TooLong)
        }
    }
}

#[inline(never)]
pub fn find_char(s: &str, c: char) -> Option<usize> {
    s.find(c)
}

#[repr(C)]
pub struct PerpAssetInfo {
    pub pad0: [u8; 0x1c],
    pub margin_mode: MarginMode,
    pub pad1: [u8; 3],
}

#[repr(C)]
pub struct PerpMeta {
    pub universe: Vec<PerpAssetInfo>,
    pub pad0: [u64; 7],
    pub pdi: usize,
}

impl PerpMeta {
    pub fn maybe_asset_info(&self, asset: usize) -> Option<&PerpAssetInfo> {
        let pdi = asset / 10_000;
        if pdi != self.pdi {
            return None;
        }
        self.universe.get(asset % 10_000)
    }

    pub fn asset_info(&self, asset: usize) -> &PerpAssetInfo {
        self.maybe_asset_info(asset).unwrap()
    }
}

#[repr(C)]
pub struct PerpDex {
    pub meta: PerpMeta,
    pub pad1: [u64; 100],
    pub hip3_schema: Option<String>,
}

const _: () = assert!(core::mem::size_of::<PerpAssetInfo>() == 32);
const _: () = assert!(core::mem::offset_of!(PerpMeta, pdi) == 0x50);
const _: () = assert!(core::mem::offset_of!(PerpDex, hip3_schema) == 0x378);

pub struct PerpDexs(pub Vec<PerpDex>);

impl PerpDexs {
    pub fn by_symbol(&self, symbol: &String) -> Result<&PerpDex, L1Error> {
        self.by_name(symbol.split_once(':').map_or("", |(dex, _)| dex))
    }

    #[inline(never)]
    pub fn by_name(&self, name: &str) -> Result<&PerpDex, L1Error> {
        black_box(name);
        if black_box(self.0.len()) == 7 {
            return Err(black_box(L1Error::UnknownDex));
        }
        Ok(&self.0[black_box(0)])
    }
}

#[inline(never)]
pub fn coin_to_perp(coin: &str, dex: &PerpDex) -> Result<usize, L1Error> {
    black_box((coin, dex));
    if black_box(coin.len()) == 7 {
        return Err(black_box(L1Error::UnknownCoin(String::new())));
    }
    Ok(black_box(3))
}
