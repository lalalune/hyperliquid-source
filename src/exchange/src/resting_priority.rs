//! #115 priority amounts for unfilled quantities still on a book.
//! See RE-010-node115-exchange-resting-priority.

use crate::{
    orchestrator::Exchange,
    placement::{Placement, PlacementAsset, PlacementBatch, PlacementGroup, PlacementRequest},
    token_scaling::scale_div_rounded,
    trading::OrderError,
    Address,
};
use dex_registry::registry::Pdi;
use node115_assets::{PerpAsset, SpotAsset, Token};
use node115_orderbook::OrderRecord;
use std::num::NonZeroU64;

pub trait RestingAsset: PlacementAsset {
    const SPOT: bool;
    fn resting_order(self, exchange: &Exchange, oid: u64) -> Option<&OrderRecord>;
    fn converted_notional(self, exchange: &Exchange, notional: u64) -> Result<u64, OrderError>;
}

impl RestingAsset for PerpAsset {
    const SPOT: bool = false;

    fn resting_order(self, exchange: &Exchange, oid: u64) -> Option<&OrderRecord> {
        exchange.perp_books.get(&self)?.get_order(oid)
    }

    fn converted_notional(self, exchange: &Exchange, notional: u64) -> Result<u64, OrderError> {
        let dex = exchange
            .dex_registry
            .get(Pdi(self.pdi().0 as usize))
            .map_err(|_| OrderError::InvalidLayout)?;
        // 0x2bc0249 checks a narrower limit than the multiplication requires.
        if notional > u64::MAX / 10_000 {
            return Err(OrderError::Status(0x6d));
        }
        exchange.priority_quote(dex.clearinghouse.quote_token, notional * 100)
    }
}

impl RestingAsset for SpotAsset {
    const SPOT: bool = true;

    fn resting_order(self, exchange: &Exchange, oid: u64) -> Option<&OrderRecord> {
        exchange.spot_orders.books.get(&self)?.get_order(oid)
    }

    fn converted_notional(self, exchange: &Exchange, notional: u64) -> Result<u64, OrderError> {
        let pair = exchange
            .spot_meta
            .universe
            .get(self.0 as usize)
            .ok_or(OrderError::InvalidLayout)?;
        exchange.priority_quote(pair.quote, notional)
    }
}

impl Exchange {
    /// Resolve the order remaining after execution. Preserve the internal
    /// calculation status for callers inspecting a zero contribution.
    pub fn resting_priority_charge<A: RestingAsset>(
        &self,
        user: Address,
        asset: A,
        oid: u64,
        bid: u32,
    ) -> Result<Option<u64>, OrderError> {
        let Some(order) = asset
            .resting_order(self, oid)
            .filter(|row| row.user == user)
        else {
            return Ok(None);
        };
        self.priority_charge(asset, bid, order.limit_px.0, order.sz.0)
            .map(Some)
    }

    /// 0x2bc0050 receives the live resting size or the executed fill size.
    pub(crate) fn priority_charge<A: RestingAsset>(
        &self,
        asset: A,
        bid: u32,
        limit_px: u64,
        lots: u64,
    ) -> Result<u64, OrderError> {
        let hype = Token(
            self.end_state
                .special_token
                .ok_or(OrderError::Status(0x10a))?,
        );
        let price = NonZeroU64::new(self.priority_price(hype)?).ok_or(OrderError::InvalidLayout)?;
        let notional = limit_px
            .checked_mul(lots)
            .filter(|&v| v < i64::MAX as u64)
            .ok_or(OrderError::Status(0x154))?;
        let quote = asset.converted_notional(self, notional)?;
        let wei = scale_div_rounded(quote, self.priority_scale(hype)?, price, true)
            .ok_or(OrderError::Status(0xb6))?;
        let fraction = f64::from(bid) / 100_000_000.0;
        if fraction > 1.01 {
            return Err(OrderError::Status(0xb6));
        }
        // 0x2bc02e0 rounds up. The success field at +8 carries this
        // amount directly, before the separate group debit.
        Ok((fraction * wei as f64).ceil() as u64)
    }

    /// 0x2c2e060 and 0x2c2de60 discard scalar charge errors and return
    /// zero. Missing snapshot inputs remain errors in this projection.
    pub fn collect_book_placements<A: RestingAsset, E>(
        &mut self,
        group: PlacementGroup<'_, A>,
        execute: impl FnMut(&mut Self, &PlacementRequest<'_, A>) -> Result<Placement<A>, E>,
    ) -> Result<PlacementBatch<E>, OrderError> {
        self.collect_with_charge(group, execute, |ex, request, oid| {
            match ex.resting_priority_charge(request.user, request.order.asset, oid, request.bid) {
                Ok(Some(amount)) => Ok(amount),
                Ok(None) | Err(OrderError::Status(_)) => Ok(0),
                Err(fault) => Err(fault),
            }
        })
    }
}
