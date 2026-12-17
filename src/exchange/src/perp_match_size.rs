//! Maker and taker limits before the first fill write on Linux node #115.
//! RE-010-node115-exchange-perp-match-size, 0x23f5460 and two timed callers.
use crate::{
    orchestrator::Exchange,
    perp_match_entry::PerpMatchEntry,
    perp_trade_limits::{TradeKind, TradeRequest},
    placement_accounts::AccountMarket,
    trading::OrderError,
    Address,
};
use dex_registry::registry::Pdi;
use node115_assets::{PerpAsset, Side};
use node115_fees::is_privileged_open_order_address;
use node115_orderbook::OrderRecord;

/// Byte at result +0x2a0, before processing any fill.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum MakerStatus {
    Capacity = 0,
    ReduceOnly = 1,
    SelfTrade = 2,
    Unchanged = 3,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MatchSize {
    pub maker: MakerStatus,
    /// A taker error can coexist with a nonzero fill.
    pub taker_error: Option<OrderError>,
    /// +0x298 is unchanged unless the taker capacity check clips the order.
    pub taker_lots: u64,
    /// Selected lots on entry to fill processing, zero on an early return.
    pub fill_lots: u64,
}

/// User and order selecting the 0x4487fa0 fee query. The caller supplies
/// the builder and fee tracker state associated with this order.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MatchFeeRequest {
    pub asset: PerpAsset,
    pub user: Address,
    pub oid: u64,
    pub side: Side,
    pub taker: bool,
}

impl Exchange {
    /// Evaluate the current opposing order. The quote callback returns the
    /// unsigned charge at 0x3c15ba0 result +0x60 for notional 1,000,000,000.
    /// The matching loop supplies its current maker and remaining quantity.
    pub fn size_perp_match(
        &self,
        entry: &PerpMatchEntry,
        maker: &OrderRecord,
        remaining: u64,
        mut quote: impl FnMut(MatchFeeRequest) -> Result<u64, OrderError>,
    ) -> Result<MatchSize, OrderError> {
        let taker = entry.pending.order;
        let asset = taker.asset;
        if !taker.crosses
            || taker.side == maker.side
            || entry.price != maker.limit_px
            || remaining > taker.lots
        {
            return Err(OrderError::InvalidLayout);
        }
        let house = &self
            .dex_registry
            .get(Pdi(asset.pdi().0 as usize))
            .map_err(|_| OrderError::InvalidLayout)?
            .clearinghouse;
        let mut result = MatchSize {
            maker: MakerStatus::Unchanged,
            taker_error: None,
            taker_lots: remaining,
            fill_lots: 0,
        };
        if remaining == 0 {
            return Ok(result);
        }
        if maker.user == taker.user
            || (is_privileged_open_order_address(&taker.user)
                && is_privileged_open_order_address(&maker.user))
        {
            result.maker = MakerStatus::SelfTrade;
            return Ok(result);
        }
        let mut lots = maker.sz.0;
        if maker.reduce_only {
            let position = house
                .funding
                .accounts
                .get(&maker.user)
                .and_then(|a| a.positions.get(&asset.0))
                .map_or(0, |p| p.size);
            if position == 0 || (position > 0) != (maker.side == Side::Ask) {
                result.maker = MakerStatus::ReduceOnly;
                return Ok(result);
            }
            let size = position.unsigned_abs();
            if size < lots && size < remaining {
                result.maker = MakerStatus::ReduceOnly
            }
            lots = lots.min(size);
        }
        if lots == 0 {
            return Ok(result);
        }
        lots = lots.min(remaining);
        let mut limits = |user, side, oid, taker| {
            let charge = quote(MatchFeeRequest {
                asset,
                user,
                oid,
                side,
                taker,
            })?;
            self.perp_trade_limits(TradeRequest {
                user,
                asset,
                side,
                price: entry.price.0,
                kind: TradeKind::Match,
                fee_rate: charge as f64 / 1e9,
                extra_balance: None,
            })
        };
        let allowed = limits(maker.user, maker.side, maker.oid, false)?.first;
        if allowed < lots {
            result.maker = MakerStatus::Capacity;
            lots = allowed;
            if lots == 0 {
                return Ok(result);
            }
        }
        let allowed = limits(taker.user, taker.side, entry.pending.oid, true)?;
        if allowed.first < lots {
            let reason = if allowed.second < lots { 3 } else { 4 };
            result.taker_error = Some(asset.rejection((1 << 63) | reason));
            result.taker_lots = allowed.first;
            lots = allowed.first;
        }
        result.fill_lots = lots;
        Ok(result)
    }
}
