//! The exchange fields that the refresh reads, at their #115 offsets.
use crate::qtys::Px;
use crate::spot_clearinghouse::SpotClearinghouse;
use crate::spot_meta::SpotMeta;
use std::num::NonZeroU64;

const KIND: u8 = if cfg!(feature = "other_kind") { 2 } else { 3 };

#[repr(C)]
pub struct PerpDex {
    pub a: [u64; 11],
    pub collateral: usize,
    pub b: [u64; 144],
    pub scale: f64,
    pub c: [u64; 5],
}

#[repr(C)]
pub struct Exchange<P> {
    pub a: [u64; 16],
    pub spot: SpotClearinghouse,
    pub b: [u64; 0x7e],
    pub pad: P,
    pub perps: Vec<PerpDex>,
    pub c: [u8; 0x3c2],
    pub kind: u8,
    pub d: [u8; 0x2f3d],
    pub marks: u64,
}

impl<P> Exchange<P> {
    /// Refreshes the price of every quote token, then the collateral price of every perp DEX.
    #[inline(never)]
    pub fn refresh_quotes(&mut self) {
        if let Some(token) = self.spot.extra {
            self.spot.meta.more.insert(token);
        }
        for &token in self
            .spot
            .meta
            .quotes()
            .iter()
            .chain(self.spot.meta.more.clone().iter())
        {
            let px = if token == 0 {
                Px(NonZeroU64::MIN)
            } else {
                let Some(px) = self.spot.price(token, &self.marks) else {
                    continue;
                };
                let decimals = self.spot.meta.decimals(token);
                if self.kind == KIND && (SpotMeta::decimals_px(px, decimals) - 1.0).abs() > 0.05 {
                    let _ = self.spot.meta.flag(token);
                }
                px
            };
            self.spot.meta.scales.insert(token, px);
        }
        for dex in &mut self.perps {
            dex.scale = self.spot.meta.token_scale(dex.collateral, 1_000_000_000) as f64 / 1e9;
        }
    }
}
