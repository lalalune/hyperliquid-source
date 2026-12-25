//! Perp price projection at ELF VA 0x4525b70, node #115 (byte match outside relocation fields).
use rust_decimal::Decimal;
use px::Px;
use units::{from_float, Failure};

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
// The node's panic locations name l1/src/perp_meta.rs (163:38 row unwrap, 287:28 6 - decimals):
// the lookup lives in that file, compiled with --remap-path-prefix PACKET/l1=l1.
#[path = "l1/src/perp_meta.rs"]
mod perp_meta;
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

fn finish(meta: &Meta, asset: u64, value: Decimal) -> Result<Px, Failure> {
    let places = meta.price_decimals(asset);
    Px::from_decimal(value, places)
}

fn main() {
    std::hint::black_box(units::succeeded as fn(Result<(), Failure>) -> bool);
    std::hint::black_box(convert as fn(&Quote, u64, &Meta) -> Result<u64, Failure>);
}
