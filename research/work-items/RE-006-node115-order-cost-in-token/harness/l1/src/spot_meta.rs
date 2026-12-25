//! Spot metadata. The node reports line 590, column 25 for the lookup of a pair.
use crate::l1_map::L1Map;
use crate::qtys::{Ntl, Wei};
use std::hint::black_box;

#[repr(C)]
pub struct Spot {
    pub base: usize,
    pub quote: usize,
    pub rest: [u64; 2],
}

#[repr(C)]
pub struct SpotMeta {
    pub spots: Vec<Spot>,
    pub tokens: Vec<[u64; 43]>,
    pub rest: [u64; 75],
    pub prices: L1Map<usize, u64>,
}

impl SpotMeta {
    /// 0x3c49220: a notional in the units of a token.
    #[inline(never)]
    pub fn ntl_to_wei(&self, token: usize, ntl: Ntl) -> Wei {
        black_box((self, token));
        black_box(Wei(ntl.0))
    }

    /// 0x3c49360: price of a token that has none in the map.
    #[inline(never)]
    pub fn reference_px(&self, token: usize) -> u64 {
        black_box(self);
        black_box(token as u64)
    }

    #[inline]
    /// The stored price of a token, else the one from the metadata.
    pub fn px(&self, token: usize) -> u64 {
        match self.prices.get(&token) {
            Some(px) => *px,
            None => self.reference_px(token),
        }
    }

    /// An amount of the first token in units of `token`.
    pub fn convert(&self, amount: Wei, token: usize, px: u64) -> Option<Wei> {
        convert(amount, token, px, true, self)
    }

    /// The same, rounded down.
    pub fn convert_down(&self, amount: Wei, token: usize, px: u64) -> Option<Wei> {
        convert(amount, token, px, false, self)
    }

    pub fn quote(&self, pair: usize) -> usize {
        self.spot(pair).quote
    }
}

/// 0x4217e60.
#[inline(never)]
fn convert(amount: Wei, token: usize, px: u64, up: bool, meta: &SpotMeta) -> Option<Wei> {
    black_box((token, px, up, meta));
    black_box(if px == 0 { None } else { Some(amount) })
}

impl SpotMeta {
    pub fn spot(&self, pair: usize) -> &Spot {








































































































































































































































































































































































































































































































































        let spot =
                       &self.spots[pair];
        spot
    }
}
