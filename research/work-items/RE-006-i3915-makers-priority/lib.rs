// SPDX-License-Identifier: MIT
//! RE-006. Perpetual execution and resting priority on Linux #115.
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
    #[inline(never)]
    pub fn scale(&self) -> u64 {
        // The checked scale follows RE-004-node115-stream-e1-byte-matches.
        fn checked(d: &Decimals) -> Option<u64> {
            let exponent = d.wei.checked_sub(d.size)?;
            10_u64.checked_pow(u32::from(exponent))
        }
        checked(self).unwrap()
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
pub struct World<const N: usize> {
    head: [u64; 16],
    special: Option<usize>,
    spot: Spot,
    middle: [u8; N],
    dexes: Vec<Clearing>,
}
pub type Small = World<{ 0x7c0 - 0x338 }>;
pub type Large = World<{ 0x1330 - 0x338 }>;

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
impl<const N: usize> World<N> {
    #[inline(always)]
    fn dex(&self, a: usize) -> &Clearing {
        self.dexes
            .get(a / 10000)
            .ok_or(LookupFailure::UnknownDex)
            .unwrap()
    }
}
#[inline(always)]
fn priority<const N: usize>(
    bid: u32,
    asset: usize,
    price: u64,
    lots: u64,
    w: &World<N>,
) -> Result<u64, Error> {
    let hype = w.special.ok_or(Error::Missing)?;
    let h = {
        let token = hype;
        match &w.spot.prices {
            Prices::Tree(m) => m.get(&token),
            Prices::Ring(q) => q
                .binary_search_by(|p| p.0.cmp(&token))
                .ok()
                .and_then(|i| q.get(i))
                .map(|p| &p.1),
        }
        .copied()
        .unwrap_or_else(|| spot_price(&w.spot, token))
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
    let quote = spot_quote(&w.spot, dex.quote, quoted);
    let scale = w.spot.tokens.get(hype).unwrap().meta.scale();
    let num = u128::from(quote) * u128::from(scale);
    let wei = u64::try_from(num.div_ceil(u128::from(h.get()))).map_err(|_| Error::Rate)?;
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
#[no_mangle]
pub fn small(bid: u32, asset: usize, price: u64, lots: u64, w: &Small) -> Result<u64, Error> {
    priority(bid, asset, price, lots, w)
}
#[no_mangle]
pub fn large(bid: u32, asset: usize, price: u64, lots: u64, w: &Large) -> Result<u64, Error> {
    priority(bid, asset, price, lots, w)
}

const _: () = {
    use std::mem::{align_of, offset_of, size_of};
    assert!(size_of::<Token>() == 0x158);
    assert!(offset_of!(Token, meta) == 0x30);
    assert!(offset_of!(Decimals, size) == 0x18 && offset_of!(Decimals, wei) == 0x19);
    assert!(size_of::<Clearing>() == 0x510 && offset_of!(Clearing, quote) == 0x58);
    assert!(offset_of!(Small, special) == 0x80 && offset_of!(Large, special) == 0x80);
    assert!(offset_of!(Small, spot) == 0x90 && offset_of!(Large, spot) == 0x90);
    assert!(offset_of!(Spot, prices) == 0x288 && offset_of!(Spot, tokens) == 0x18);
    assert!(offset_of!(Small, dexes) == 0x7c0 && offset_of!(Large, dexes) == 0x1330);
    assert!(size_of::<Result<u64, Error>>() == 112 && align_of::<Error>() == 16);
    assert!(size_of::<LookupFailure>() == 112 && align_of::<LookupFailure>() == 16);
};
#[cfg(test)]
mod fixture;
#[cfg(test)]
use fixture::{spot_price, spot_quote};
#[cfg(test)]
fn main() {
    fixture::run()
}
