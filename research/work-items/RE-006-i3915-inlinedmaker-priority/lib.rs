// SPDX-License-Identifier: MIT
//! RE-006. Central perpetual fill and resting priority on Linux #115.
// Adapted from RE-006-i3915-makers-priority/lib.rs. The central scale
// conversion is a separate call. See RE-010-node115-exchange-leg.
#![allow(dead_code)]
use std::collections::{BTreeMap, VecDeque};
use std::num::NonZeroU64;

#[repr(C)]
pub struct Clearing {
    before: [u64; 11],
    quote: u64,
    after: [u64; 150],
}
#[repr(C)]
pub struct Decimals {
    prefix: [u64; 3],
    size: u8,
    wei: u8,
}
impl Decimals {
    #[inline(always)]
    pub fn scale(&self) -> u64 {
        // Same checked non-zero scale as src/exchange/src/token_scaling.rs.
        self.wei
            .checked_sub(self.size)
            .and_then(|d| 10_u64.checked_pow(d.into()))
            .filter(|factor| *factor != 0)
            .unwrap()
    }
}
#[repr(C)]
pub struct Token {
    before: [u64; 6],
    meta: Decimals,
    tail: [u64; 33],
}
#[repr(C)]
pub struct Spot {
    head: [u64; 3],
    tokens: Vec<Token>,
    tail: [u64; 75],
    prices: Prices,
}
pub enum Prices {
    Ring(VecDeque<(usize, NonZeroU64)>),
    Tree(BTreeMap<usize, NonZeroU64>),
}
#[repr(C)]
pub struct World {
    head: [u64; 16],
    special: Option<usize>,
    spot: Spot,
    middle: [u8; 0x7c0 - 0x338],
    dexes: Vec<Clearing>,
}

#[repr(u16)]
#[derive(Debug)]
pub enum Error {
    // Only Conversion, Rate, Missing and Product are returned here. Other
    // variants constrain size, niche and drop behavior only.
    General = 0,
    Message(String) = 62,
    Conversion = 0x6d,
    Rate = 0xb6,
    Missing = 0x10a,
    Product = 0x154,
    Detail(u64, Box<dyn std::error::Error + Send + Sync>) = 0x160,
    Last([u128; 6]) = 0x1a1,
}

#[cfg(not(test))]
unsafe extern "Rust" {
    safe fn spot_price(spot: &Spot, asset: usize) -> NonZeroU64;
    safe fn spot_quote(spot: &Spot, token: u64, amount: u64) -> u64;
}

#[repr(u16)]
#[derive(Debug)]
enum LookupFailure {
    // Separate diagnostic drop site. Only UnknownDex occurs in these frames.
    UnknownDex = 0x156,
    Message(String) = 62,
    Detail(u64, Box<dyn std::error::Error + Send + Sync>) = 0x160,
    Last([u128; 6]) = 0x1a1,
}
impl World {
    #[inline(always)]
    fn dex(&self, a: usize) -> &Clearing {
        self.dexes
            .get(a / 10000)
            .ok_or(LookupFailure::UnknownDex)
            .unwrap()
    }
}
#[inline(never)]
pub fn scale_div_rounded(
    amount: u64,
    token: usize,
    price: NonZeroU64,
    upward: bool,
    spot: &Spot,
) -> Option<u64> {
    let scale = spot.tokens.get(token).unwrap().meta.scale();
    let n = u128::from(amount) * u128::from(scale);
    let d = u128::from(price.get());
    let k = if upward { n.div_ceil(d) } else { n / d };
    u64::try_from(k).ok()
}
#[no_mangle]
pub fn fill_priority(
    bid: u32,
    asset: usize,
    price: u64,
    lots: u64,
    w: &World,
) -> Result<u64, Error> {
    let hype = w.special.ok_or(Error::Missing)?;
    let spot = &w.spot;
    let h = {
        let token = hype;
        match &spot.prices {
            Prices::Tree(m) => m.get(&token),
            Prices::Ring(q) => q
                .binary_search_by(|p| p.0.cmp(&token))
                .ok()
                .and_then(|i| q.get(i))
                .map(|p| &p.1),
        }
        .copied()
        .unwrap_or_else(|| spot_price(spot, token))
    };
    let dex = w.dex(asset);
    let notional = price
        .checked_mul(lots)
        .and_then(|p| (p < i64::MAX as u64).then_some(p))
        .ok_or(Error::Product)?;
    // Only a product that passes this stricter threshold can reach the quote helper.
    let quoted = Some(notional.wrapping_mul(100))
        .filter(|_| notional <= u64::MAX / 10000)
        .ok_or(Error::Conversion)?;
    let quote = spot_quote(spot, dex.quote, quoted);
    let wei = scale_div_rounded(quote, hype, h, true, spot).ok_or_else(|| Error::Rate)?;
    let fraction = f64::from(bid) / 100_000_000.;
    if !(fraction <= 1.01) {
        return Err(Error::Rate);
    }
    let x = (fraction * wei as f64).ceil();
    let x = if !x.is_finite() {
        0.
    } else if x > u64::MAX as f64 {
        u64::MAX as f64
    } else {
        x
    };
    Ok(x as u64)
}
const _: () = {
    use std::mem::{align_of, offset_of, size_of};
    assert!(size_of::<Token>() == 0x158);
    assert!(offset_of!(Token, meta) == 0x30);
    assert!(offset_of!(Decimals, size) == 0x18 && offset_of!(Decimals, wei) == 0x19);
    assert!(size_of::<Clearing>() == 0x510 && offset_of!(Clearing, quote) == 0x58);
    assert!(offset_of!(World, special) == 0x80);
    assert!(offset_of!(World, spot) == 0x90);
    assert!(offset_of!(Spot, prices) == 0x288 && offset_of!(Spot, tokens) == 0x18);
    assert!(offset_of!(World, dexes) == 0x7c0);
    assert!(size_of::<Result<u64, Error>>() == 112 && align_of::<Error>() == 16);
    assert!(size_of::<LookupFailure>() == 112 && align_of::<LookupFailure>() == 16);
};

#[cfg(test)]
include!("fixture.rs");
