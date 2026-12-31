#![forbid(unsafe_code)]
#![allow(dead_code)]

use base_l1map::L1Map;
use rust_decimal::prelude::FromPrimitive;
use rust_decimal::Decimal;
use std::hint::black_box;
use std::num::NonZeroU64;
use std::sync::Arc;

#[repr(u16)]
#[derive(Debug)]
pub enum L1Error {
    Pad([u128; 6]) = 0,
    V1(String) = 1,
    V61(Box<dyn std::error::Error + Send + Sync>) = 61,
    V62(String) = 62,
    V70(Vec<u64>) = 70,
    V80(Arc<u64>) = 80,
    V90(Vec<String>) = 90,
    V100(Box<[u64; 9]>) = 100,
    InvalidDecimal = 0xb0,
    V240((String, Vec<u128>)) = 240,
    V250(String) = 250,
    NonZeroCollateral = 0x101,
    UnknownDex = 0x156,
    V367(String) = 367,
    V381(String) = 381,
    V392(Option<String>) = 392,
    NoHip3Schema = 0x19e,
    Last(String) = 0x1a1,
}

const _: () = assert!(core::mem::size_of::<L1Error>() == 0x70);
const _: () = assert!(core::mem::align_of::<L1Error>() == 0x10);

pub fn decimal_from_f64(value: f64) -> Result<Decimal, L1Error> {
    Ok(Decimal::from_f64(value).ok_or(L1Error::InvalidDecimal)?)
}

pub fn drop_error_helper(r: Result<(), L1Error>) -> bool {
    r.is_ok()
}

#[derive(Clone, Copy)]
pub struct Time {
    pub words: [u32; 3],
}

const _: () = assert!(core::mem::size_of::<Time>() == 12);

#[repr(C)]
pub struct Oracle {
    pub _opaque: [u64; 1],
}

impl Oracle {
    #[inline(never)]
    pub fn px_fresh(&self, asset: usize, now: &Time, slow: bool) -> Option<NonZeroU64> {
        if black_box(false) {
            panic!("stand-in");
        }
        black_box((self, asset, now, slow));
        black_box(NonZeroU64::new(1))
    }
}

#[derive(Clone, Copy)]
pub struct Pdi(pub usize);

impl Pdi {
    #[inline]
    pub fn perp(self, idx: usize) -> usize {
        self.0 * 10_000 + idx
    }
}

#[repr(C)]
pub struct PerpAssetInfo {
    pub name: String,
    pub pad0: [u8; 5],
    pub sz_decimals: u8,
    pub pad1: [u8; 2],
}

const _: () = assert!(core::mem::size_of::<PerpAssetInfo>() == 32);
const _: () = assert!(core::mem::offset_of!(PerpAssetInfo, sz_decimals) == 0x1d);

const fn decimal_divisors() -> [f64; 256] {
    let mut divisors = [1.0; 256];
    let mut i = 1;
    while i < 256 {
        divisors[i] = divisors[i - 1] * 10.0;
        i += 1;
    }
    divisors
}

static DECIMAL_DIVISORS: [f64; 256] = decimal_divisors();

#[repr(C)]
pub struct PerpMeta {
    pub universe: Vec<PerpAssetInfo>,
    pub pad0: [u64; 7],
    pub pdi: Pdi,
}

const _: () = assert!(core::mem::offset_of!(PerpMeta, pdi) == 0x50);

impl PerpMeta {
    pub fn maybe_asset_info(&self, asset: usize) -> Option<&PerpAssetInfo> {
        let pdi = asset / 10_000;
        if pdi != self.pdi.0 {
            return None;
        }
        self.universe.get(asset % 10_000)
    }

    pub fn asset_info(&self, asset: usize) -> &PerpAssetInfo {
        self.maybe_asset_info(asset).unwrap()
    }

    pub fn px_mult_from_px(&self, asset: usize, usdt_usdc_px: f64) -> f64 {
        let is_usdc = self.pdi.0 == 0
            && self
                .maybe_asset_info(asset)
                .is_some_and(|info| "HYPE" == info.name || "PURR" == info.name);
        if is_usdc {
            1.0
        } else {
            (usdt_usdc_px - 1.0) + 1.0
        }
    }

    pub fn px_to_f64(&self, asset: usize, raw_px: u64) -> f64 {
        let sz_dec = self.asset_info(asset).sz_decimals;
        let px_dec = 6u8 - sz_dec;
        (raw_px as f64) / DECIMAL_DIVISORS[usize::from(px_dec)]
    }
}

#[repr(C)]
pub struct Hip3Sub {
    pub fee_scales: L1Map<usize, u64>,
    pub asset_to_main: L1Map<usize, usize>,
}

const _: () = assert!(core::mem::size_of::<Hip3Sub>() == 0x40);
const _: () = assert!(core::mem::offset_of!(Hip3Sub, asset_to_main) == 0x20);

#[repr(C)]
pub struct PerpDex {
    pub meta: PerpMeta,
    pub collateral_token: usize,
    pub pad1: [u64; 29],
    pub oracle: Oracle,
    pub pad2: [u64; 69],
    pub deployer: Option<String>,
    pub pad3: [u64; 15],
    pub sub: Option<Hip3Sub>,
    pub pad4: [u64; 25],
}

const _: () = assert!(core::mem::offset_of!(PerpDex, collateral_token) == 0x58);
const _: () = assert!(core::mem::offset_of!(PerpDex, oracle) == 0x148);
const _: () = assert!(core::mem::offset_of!(PerpDex, deployer) == 0x378);
const _: () = assert!(core::mem::offset_of!(PerpDex, sub) == 0x408);
const _: () = assert!(core::mem::size_of::<PerpDex>() == 0x510);

impl PerpDex {
    pub fn check_hip3(&self) -> Result<(), L1Error> {
        if !(self.deployer.is_some() & self.sub.is_some()) {
            return Err(L1Error::NoHip3Schema);
        }
        if self.collateral_token != 0 {
            return Err(L1Error::NonZeroCollateral);
        }
        Ok(())
    }

    pub fn main_asset(&self, asset: usize) -> Option<usize> {
        self.deployer.as_ref()?;
        self.sub.as_ref()?.asset_to_main.get(&asset).copied()
    }
}

pub struct Clearinghouses(pub Vec<PerpDex>);

impl Clearinghouses {
    #[inline]
    pub fn get(&self, pdi: Pdi) -> &PerpDex {
        self.0.get(pdi.0).ok_or(L1Error::UnknownDex).unwrap()
    }
}
