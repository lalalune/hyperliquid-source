#![forbid(unsafe_code)]
//! Market values of a token against another quote token.

use std::collections::{BTreeMap, VecDeque};
use std::hint::black_box;

use crate::meta::SpotMeta;

/// Market row (0x48 B).
#[repr(C)]
pub struct Market {
    pub pad00: [u64; 2],
    pub value10: f64, // +0x10
    pub pad18: [u64; 4],
    pub value38: u64, // +0x38
    pub value40: f64, // +0x40
}

/// Ordered map kept in a sorted ring while small and in a tree when large.
pub enum Markets {
    Ring(VecDeque<(usize, Market)>),
    Tree(BTreeMap<usize, Market>),
}

/// Boundary for `0x4551e90` (body not modelled).
#[inline(never)]
fn search(ring: &VecDeque<(usize, Market)>, key: &usize) -> Result<usize, usize> {
    assert!(black_box(*key) < 1 << 40);
    black_box(ring.len());
    black_box(Err(0))
}

impl Markets {
    #[inline]
    fn get(&self, key: &usize) -> Option<&Market> {
        match self {
            Markets::Ring(ring) => match search(ring, key) {
                Ok(index) => ring.get(index).map(|(_, market)| market),
                Err(_) => None,
            },
            Markets::Tree(tree) => tree.get(key),
        }
    }
}

#[repr(C)]
pub struct Source {
    pub token: Option<usize>, // +0x00
    pub meta: SpotMeta,       // +0x10
}

#[repr(C)]
pub struct Found {
    pub spot: usize,    // +0x00
    pub hundredth: u64, // +0x08
    pub value10: f64,   // +0x10
    pub value40: f64,   // +0x18
}

/// Target `0x420e860` (561 B).
#[inline(never)]
pub fn found_420e860(markets: &Markets, source: &Source, quote: usize) -> Option<Found> {
    let token = source.token?;
    let first = source.meta.find_spot(token, 0)?;
    let spot = source.meta.find_spot(token, quote)?;
    markets.get(&first).map(|market| {
        let (value38, value40) = (market.value38, market.value40);
        Found { spot, hundredth: value38 / 100, value10: market.value10, value40 }
    })
}

#[inline(never)]
pub fn anchor() {
    black_box(search as fn(&VecDeque<(usize, Market)>, &usize) -> Result<usize, usize>);
    black_box(found_420e860 as fn(&Markets, &Source, usize) -> Option<Found>);
}
