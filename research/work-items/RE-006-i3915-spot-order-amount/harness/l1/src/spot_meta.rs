//! Spot metadata.
use crate::l1_map::L1Map;
use crate::qtys::{Ntl, Px, Wei};
use std::hint::black_box;

#[repr(C)]
pub struct Spot {
    pub base: usize,
    pub quote: usize,
    pub rest: [u64; 2],
}

#[repr(C)]
pub struct Spec([u64; 5]);

#[repr(C)]
pub struct Token {
    head: [u64; 6],
    pub spec: Spec,
    rest: [u64; 32],
}

#[repr(C)]
pub struct SpotMeta {
    pub spots: Vec<Spot>,
    pub tokens: Vec<Token>,
    pub rest: [u64; 75],
    pub prices: L1Map<usize, Px>,
}

impl Spec {
    /// 0x3c4b280: units of a token in one unit of size.
    #[inline(never)]
    fn wei_per_sz(&self) -> u64 {
        black_box(self).0[0]
    }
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
    pub fn reference_px(&self, token: usize) -> Px {
        black_box((self, token));
        black_box(Px(std::num::NonZeroU64::MIN))
    }

    /// The stored price of a token, else the one from the metadata.
    #[inline]
    pub fn px(&self, token: usize) -> Px {
        match self.prices.get(&token) {
            Some(px) => *px,
            None => self.reference_px(token),
        }
    }

    pub fn token(&self, token: usize) -> &Token {
        self.tokens.get(token).unwrap()
    }

    /// An amount in units of `token` at price `px`, rounded up.
    pub fn convert_up(&self, amount: Wei, token: usize, px: Px) -> Option<Wei> {
        let scaled = self.token(token).spec.wei_per_sz() as u128 * amount.0 as u128;
        let px = px.0.get() as u128;
        let whole = scaled / px;
        let rest = scaled % px;
        u64::try_from(whole + (rest != 0) as u128).ok().map(Wei)
    }

    pub fn quote(&self, pair: usize) -> usize {
        self.spots[pair].quote
    }
}
