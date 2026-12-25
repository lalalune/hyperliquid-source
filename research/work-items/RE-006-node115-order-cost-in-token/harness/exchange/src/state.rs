//! The fields of the state that the functions read.
use super::WORDS;
use l1::dex_registry::Registry;
use l1::error::Error;
use l1::qtys::{Ntl, Round, Wei};
use l1::spot_meta::SpotMeta;
use std::cell::Cell;

/// `WORDS` words stand between the prices and the dex registry.
#[repr(C)]
pub struct State {
    head: [Cell<u64>; 16],
    pub token: Option<usize>,
    pub meta: SpotMeta,
    rest: [u64; WORDS],
    pub perps: Registry,
}

impl State {
    /// `rate` is in units of 1e-8. 0.1 percent and 1,000,000 units are added on top.
    #[inline]
    pub fn in_token(&self, total: Wei, token: usize, rate: u32) -> Result<Wei, Error> {
        let px = self.meta.px(token);
        let Some(cost) = self.meta.convert(total, token, px).and_then(|v| v.scale(rate as f64 / 1e8, Round::Up)) else {
            return Err(Error::NoAmount);
        };
        let cost = cost.scale(1.001, Round::Cut).ok_or(Error::BadScale)?;
        Ok(cost + Wei(1_000_000))
    }

    pub fn spot_total(&self, orders: &[(usize, Ntl)]) -> Result<Wei, Error> {
        let meta = &self.meta;
        let mut total = Wei(0);
        for &(pair, ntl) in orders {
            let ntl = ntl.spot_to_spot().ok_or(Error::Overflow)?;
            let wei = meta.ntl_to_wei(meta.quote(pair), ntl);
            total = total.checked_add(wei).ok_or(Error::Overflow)?;
        }
        Ok(total)
    }

    pub fn perp_total(&self, orders: &[(usize, Ntl)]) -> Result<Wei, Error> {
        let meta = &self.meta;
        let mut total = Wei(0);
        for &(asset, ntl) in orders {
            let dex = self.perps.of_asset(asset);
            let ntl = ntl.perp_to_spot().ok_or(Error::Overflow)?;
            let wei = meta.ntl_to_wei(dex.collateral, ntl);
            total = total.checked_add(wei).ok_or(Error::Overflow)?;
        }
        Ok(total)
    }
}
