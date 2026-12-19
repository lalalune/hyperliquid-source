//! The trades that node #115 makes from a borrow-lend liquidation: `0x2be9235..0x2be97a7`.
//!
//! No order reaches a book. Each supply that the liquidator takes becomes one finished trade, in
//! which the liquidated account sells to [`SYSTEM_USER`](crate::set_bole::SYSTEM_USER).

use std::collections::BTreeMap;

use node115_assets::{
    meta::{MetaError, SpotTokenMeta},
    Token,
};
use node115_element_builder::Reserve;

use crate::bole_reserve::shares_to_wei_floor;
use crate::liquidation_plan::LiquidationPlan;
use crate::reserve_vote::SpotView;
use crate::token_scaling::percent_div_with_scale;

/// The largest value of a trade (`0x449bd98`). The size is cut to fit it.
pub const MOST_TRADED: u64 = 1_000_000_000_000_000_000;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LiquidationTrade {
    pub pair: usize,
    /// In lots of the pair's base token. It can be zero.
    pub size: u64,
    pub px: u64,
    /// The price times the size.
    pub value: u64,
    pub oracle_px: u64,
    /// The same number for both sides.
    pub order: u64,
}

/// The token, the wei and the part of the oracle price for one supply.
type Taken = (u64, u64, f64);

struct Market<'a> {
    reserves: &'a BTreeMap<u64, Reserve>,
    spot: &'a SpotView<'a>,
}

impl Market<'_> {
    fn token(&self, token: u64) -> Result<&SpotTokenMeta, MetaError> {
        let tokens = &self.spot.meta.tokens;
        let found = usize::try_from(token).ok().and_then(|at| tokens.get(at));
        found.ok_or(MetaError::SpotTokenOutOfBounds {
            token,
            len: tokens.len(),
        })
    }

    /// One side of `0x2d27720`: the value in token 0, or `None` without a reserve or if the value
    /// of one entry is out of range.
    fn value(&self, entries: &[(u64, u64)], round_up: bool) -> Result<Option<u64>, MetaError> {
        let mut total = 0_u64;
        for &(token, wei) in entries {
            let Some(reserve) = self.reserves.get(&token) else {
                return Ok(None);
            };
            let scale = self.token(token)?.wei_per_sz()?;
            let Some(value) = percent_div_with_scale(wei, reserve.oracle_px, scale, round_up)
            else {
                return Ok(None);
            };
            total = total.saturating_add(value);
        }
        Ok(Some(total))
    }

    /// Every supply taken, or `None` if nothing is traded.
    fn taken(&self, plan: &LiquidationPlan) -> Result<Option<Vec<Taken>>, MetaError> {
        let Some(seized) = &plan.seized else {
            let debts = self.value(&plan.debts, true)?;
            let supplies = self.value(&plan.supplies, false)?;
            let (Some(debts), Some(supplies)) = (debts, supplies) else {
                return Ok(None);
            };
            let part = if supplies == 0 {
                1.0
            } else {
                debts as f64 / supplies as f64
            };
            let rows = plan.supplies.iter();
            return Ok(Some(rows.map(|&(token, wei)| (token, wei, part)).collect()));
        };
        let rows = seized.iter().map(|(token, seizure)| {
            let index = self.reserves.get(token)?.supply_state.index;
            let wei = shares_to_wei_floor(seizure.leg.shares, index).ok()?;
            Some((*token, wei, seizure.price))
        });
        Ok(rows.collect())
    }

    /// `0x2c80670`, with the record from `0x449bd50`. The first listed pair quoted in token 0 is
    /// used; token 0 itself, and a token without such a pair, are not traded.
    fn trade(
        &self,
        (token, wei, part): Taken,
        next_order: &mut u64,
    ) -> Result<Option<LiquidationTrade>, MetaError> {
        if token == 0 {
            return Ok(None);
        }
        self.token(token)?;
        let pairs = &self.spot.meta.universe;
        let listed = usize::try_from(token)
            .ok()
            .and_then(|at| self.spot.token_spots.get(at))
            .ok_or(MetaError::SpotTokenOutOfBounds {
                token,
                len: self.spot.token_spots.len(),
            })?;
        for &pair in listed {
            let row = pairs.get(pair).ok_or(MetaError::SpotPairOutOfBounds {
                pair: pair as u64,
                len: pairs.len(),
            })?;
            if row.quote != Token(0) {
                continue;
            }
            let Some(reserve) = self.reserves.get(&token) else {
                return Ok(None);
            };
            let oracle_px = reserve.oracle_px;
            // A part of 2^-54 or less is lost here.
            let part = part - 1.0 + 1.0;
            let px = (part * oracle_px as f64).round();
            let px = if px == f64::INFINITY { 0.0 } else { px };
            let px = (px as u64).max(1);
            let order = *next_order;
            *next_order = order.saturating_add(1);
            let lots = wei / self.token(row.base.0)?.wei_per_sz()?;
            let size = lots.min(MOST_TRADED / px);
            return Ok(Some(LiquidationTrade {
                pair,
                size,
                px,
                value: px * size,
                oracle_px,
                order,
            }));
        }
        Ok(None)
    }
}

/// The trades for one plan, after [`transfer_positions`](crate::liquidation_transfer::transfer_positions).
///
/// If everything is taken, each supply is sold at the same part of its oracle price: the value of
/// the debts over that of the supplies. Otherwise each is sold at the price from the plan. Without
/// a reserve or a value for any of them there are no trades at all, although the shares have moved.
/// `next_order` is the word at `+0x38` of the exchange state; a trade takes one number from it.
/// An error is a panic in the target.
pub fn liquidation_trades(
    plan: &LiquidationPlan,
    reserves: &BTreeMap<u64, Reserve>,
    spot: &SpotView<'_>,
    next_order: &mut u64,
) -> Result<Vec<LiquidationTrade>, MetaError> {
    let market = Market { reserves, spot };
    let mut trades = Vec::new();
    for row in market.taken(plan)?.into_iter().flatten() {
        trades.extend(market.trade(row, next_order)?);
    }
    Ok(trades)
}
