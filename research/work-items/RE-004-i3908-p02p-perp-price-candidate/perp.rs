//! Perp price projection at ELF VA 0x4525b70, node #115 (unmatched same-extent candidate).
use rust_decimal::Decimal;
use std::num::NonZeroU64;
use units::{from_float, scale, Failure};

const MAX_DECIMALS: u8 = 6;

#[repr(C)]
pub struct Asset {
    prefix: [u8; 29],
    decimals: u8,
    tail: [u8; 2],
}
#[repr(C)]
pub struct Meta {
    assets: Vec<Asset>,
    pad: [u64; 7],
    dex: u64,
}
impl Meta {
    #[inline]
    fn get(&self, asset: u64) -> Option<&Asset> {
        if asset / 10_000 == self.dex {
            self.assets.get((asset % 10_000) as usize)
        } else {
            None
        }
    }
    fn price_decimals(&self, asset: u64) -> u8 {
        let a = self.get(asset).unwrap();
        MAX_DECIMALS - a.decimals
    }
}
#[repr(C)]
pub struct Quote {
    num: f64,
    den: f64,
    limit: f64,
    cap: u64,
}

#[unsafe(no_mangle)]
pub fn convert(q: &Quote, asset: u64, meta: &Meta) -> Result<u64, Failure> {
    if (q.cap as f64) < q.limit {
        return Ok(0);
    }
    if !q.num.is_finite() || !q.den.is_finite() || q.den.abs() < 1e-15 || !(q.num / q.den).is_finite() {
        return Ok(0);
    }
    Ok(finish(meta, asset, from_float(q.num / q.den)?)?.get())
}

fn finish(meta: &Meta, asset: u64, value: Decimal) -> Result<NonZeroU64, Failure> {
    let places = meta.price_decimals(asset);
    let units = scale(&value, 2, places).map_err(|_| Failure::Invalid)?;
    if units == 0 {
        return Err(Failure::Invalid);
    }
    NonZeroU64::new(units).ok_or(Failure::Invalid)
}

fn main() {
    std::hint::black_box(units::succeeded as fn(Result<(), Failure>) -> bool);
    std::hint::black_box(convert as fn(&Quote, u64, &Meta) -> Result<u64, Failure>);
}
