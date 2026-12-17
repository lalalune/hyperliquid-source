//! Maker and taker limits before the first fill write on Linux node #115.
//! RE-010-node115-exchange-perp-match-size, 0x23f5460 and two timed callers.
use crate::perp_rest_risk::TradeLimits;
use crate::{
    orchestrator::Exchange,
    perp_match_entry::PerpMatchEntry,
    perp_trade_limits::{TradeKind, TradeRequest},
    placement_accounts::AccountMarket,
    trading::OrderError,
    Address,
};
use dex_registry::registry::Pdi;
use node115_assets::{PerpAsset, Side, Sz, Szi};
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
pub struct OrderMatchSize {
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
    ) -> Result<OrderMatchSize, OrderError> {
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
        let pair = MatchCandidate {
            taker: taker.user,
            taker_side: taker.side,
            remaining: Sz(remaining),
            maker: maker.user,
            maker_size: maker.sz,
            reduce_position: maker.reduce_only.then(|| {
                Szi(house
                    .funding
                    .accounts
                    .get(&maker.user)
                    .and_then(|a| a.positions.get(&asset.0))
                    .map_or(0, |p| p.size))
            }),
        };
        let selected = pair.try_size(|user, side| {
            let taker = side == taker.side;
            let oid = if taker { entry.pending.oid } else { maker.oid };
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
        })?;
        Ok(OrderMatchSize {
            maker: selected.maker,
            taker_error: (selected.taker_reason != ((1 << 63) | 27))
                .then(|| asset.rejection(selected.taker_reason)),
            taker_lots: selected.remaining.0,
            fill_lots: selected.fill.0,
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MatchSize {
    pub maker: MakerStatus,
    /// Raw word at +0x278. A rejection can accompany a partial fill.
    pub taker_reason: u64,
    /// Live size at +0x298 before any fill subtraction.
    pub remaining: Sz,
    /// RCX at 0x23f5875, or zero for the no-fill return.
    pub fill: Sz,
}

/// One opposing pair after the crossing and price checks.
#[derive(Clone, Copy, Debug)]
pub struct MatchCandidate {
    pub taker: Address,
    pub taker_side: Side,
    pub remaining: Sz,
    pub maker: Address,
    pub maker_size: Sz,
    /// None for ordinary makers. A reduce-only maker without a position
    /// supplies Some(Szi(0)).
    pub reduce_position: Option<Szi>,
}

impl MatchCandidate {
    /// Query limits in fee lookup order. The caller supplies the price,
    /// asset and fee context for this pair.
    pub fn size(self, mut limits: impl FnMut(Address, Side) -> TradeLimits) -> MatchSize {
        self.try_size(|user, side| Ok::<_, std::convert::Infallible>(limits(user, side)))
            .unwrap_or_else(|never| match never {})
    }

    fn try_size<E>(
        self,
        mut limits: impl FnMut(Address, Side) -> Result<TradeLimits, E>,
    ) -> Result<MatchSize, E> {
        let mut result = MatchSize {
            maker: MakerStatus::Unchanged,
            taker_reason: (1 << 63) | 27,
            remaining: self.remaining,
            fill: Sz(0),
        };
        if self.remaining.0 == 0 {
            return Ok(result);
        }
        if self.taker == self.maker
            || (is_privileged_open_order_address(&self.taker)
                && is_privileged_open_order_address(&self.maker))
        {
            result.maker = MakerStatus::SelfTrade;
            return Ok(result);
        }

        let mut lots = self.maker_size.0.min(self.remaining.0);
        if let Some(Szi(position)) = self.reduce_position {
            if position == 0 || (position < 0) != (self.taker_side == Side::Ask) {
                result.maker = MakerStatus::ReduceOnly;
                return Ok(result);
            }
            // Both setb predicates at 0x23f584d and 0x23f5853 must hold.
            if position.unsigned_abs() < lots {
                lots = position.unsigned_abs();
                result.maker = MakerStatus::ReduceOnly;
            }
        }
        if lots == 0 {
            return Ok(result);
        }

        let maker = limits(self.maker, self.taker_side.opposite())?;
        if maker.first < lots {
            result.maker = MakerStatus::Capacity;
            lots = maker.first;
            if lots == 0 {
                return Ok(result);
            }
        }
        let taker = limits(self.taker, self.taker_side)?;
        if taker.first < lots {
            // 0x23f57fe compares against the candidate after maker clipping.
            result.taker_reason = (1 << 63) | if taker.second < lots { 3 } else { 4 };
            result.remaining = Sz(taker.first);
            lots = taker.first;
        }
        result.fill = Sz(lots);
        Ok(result)
    }
}
