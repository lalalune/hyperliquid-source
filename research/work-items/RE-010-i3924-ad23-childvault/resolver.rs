// RE-010 #3924. Stand-in cross-crate ABI. None of the resolver implementation
// or the data behind the two context references is claimed as rebuilt.
use std::{collections::BTreeMap, mem::MaybeUninit};

// The size, alignment, discriminants, destructor call and Debug vtable matter.
// Unobserved cases supply drop glue and layout without guessing actual variants.
#[derive(Debug)]
#[repr(u16)]
pub enum Error {
    Wide([u128; 6]) = 0,
    Strings(Vec<String>) = 1,
    Nested(Vec<Vec<String>>) = 2,
    Rows(BTreeMap<u64, String>) = 3,
    Lists(BTreeMap<String, Vec<usize>>) = 4,
    Named(usize) = 0x65,
    UnknownDex = 0x156,
    TooLarge(*const u8) = 0x158,
    Spot(MaybeUninit<usize>) = 0x174,
    Last = 0x1a1,
}

#[repr(C)]
pub struct Dex {
    before: [u8; 0x378],
    pub name: Option<String>,
    after: [u8; 0x510 - 0x378 - 24],
}

pub enum Market {
    Perp(usize),
    Spot(usize),
}

#[cfg(not(fixture))]
#[inline(never)]
pub fn market(asset: u32, dexes: &Vec<Dex>, spot: &[u8; 16]) -> Result<Market, Error> {
    std::hint::black_box((asset, dexes, spot));
    std::hint::black_box(Ok(Market::Perp(0)))
}

#[cfg(fixture)]
impl Dex {
    pub fn sample(name: Option<String>) -> Self {
        Self {
            before: [0; 0x378],
            name,
            after: [0; 0x510 - 0x378 - 24],
        }
    }
}

// Exercise the asset bands observed in the #115 resolver at 0x46aac00.
// These are fixtures, not a replacement resolver. In particular they assume
// the spot lookup succeeds, allow a deliberately invalid dex quotient and
// can coalesce two identifiers to test the caller's set behavior.
#[cfg(fixture)]
pub fn market(asset: u32, _: &Vec<Dex>, spot: &[u8; 16]) -> Result<Market, Error> {
    let n = asset as usize;
    match asset {
        u32::MAX => Err(Error::Strings(vec![String::from("fixture")])),
        9 if spot[1] == 1 => Ok(Market::Perp(8)),
        0..=9_999 => Ok(Market::Perp(n)),
        10_000..=109_999 => Ok(Market::Spot(n - 10_000)),
        110_000..=99_999_999 => Ok(Market::Perp(n - 100_000)),
        _ => Ok(Market::Spot(n)),
    }
}
