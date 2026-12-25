//! The stored-order scan of a perpetual book: node #115's 0x591c1e0, called
//! by 0x54d57b0 at 0x54d6d35 as `0x591c1e0(out, book, exchange)`. Observed
//! by running it whole in tools/x86_115.py
//! (RE-006-i3915-trailing-scan).
//!
//! The scan needs a best bid and a best ask (0x50eaf10; a missing side or a
//! zero midpoint answers none and changes nothing). It reads the asset
//! price `px` from the clearinghouse row (+0x20, the price the shaper
//! 0x5a21510 also reads), then walks every owner's stored orders in address
//! and order-ID order:
//!
//! - A fixed trigger without a parent is selected when `px` reaches its
//!   trigger price (`TriggerCondition::should_trigger`); with a parent it is
//!   skipped (0x591c7c2).
//! - A trailing order whose best is zero waits for its activation price
//!   (`px` at or above it for a sell, at or below for a buy). The pass that
//!   reaches it sets best to `px` and goes on to the next order; no
//!   activation price skips the order.
//! - Otherwise best follows `px` up (sell) or down (buy). Both writes of
//!   best are skipped when `px` times size is above `u64::MAX / 10`. The
//!   trigger price comes from best as in the activation (zero skips the
//!   order), the stored limit price is rewritten as `market_bound` of the
//!   trigger, and the order is selected when `px` is at or below the
//!   trigger (sell) or at or above it (buy).
//!
//! The selected orders are sorted, stably, by a size: the order size, or
//! for a reduce-only order the smaller of its size and the owner's position
//! when that position is reduced by the order's side, else zero.
use crate::{
    orchestrator::Exchange, perp_stored_status::PerpTriggerRule, trading::OrderError, Address,
};
use node115_assets::{PerpAsset, Px, Side};
use node115_orderbook::mid_market_order_builder::tick_size;

/// The result of 0x591c1e0 when the book has both sides.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PerpStoredScan {
    /// Result +0x18: the midpoint of best bid and ask, rounded down.
    pub mid: u64,
    /// Result +0x20: the asset price the orders were compared with.
    pub price: u64,
    /// Result +0x28.
    pub asset: PerpAsset,
    /// Result Vec (0x20-byte rows: order ID, owner), in sorted order.
    pub selected: Vec<(Address, u64)>,
}

impl Exchange {
    /// Scan the stored orders of `asset` (0x591c1e0). Updates the best price
    /// and stored limit price of trailing orders; returns `None` (2^63)
    /// when the book lacks a side.
    pub fn scan_perp_stored(
        &mut self,
        asset: PerpAsset,
    ) -> Result<Option<PerpStoredScan>, OrderError> {
        let (bid, ask) = self.perp_books.bbo(&asset);
        let (Some(bid), Some(ask)) = (bid, ask) else {
            return Ok(None);
        };
        let mid = (bid.0 & ask.0) + ((bid.0 ^ ask.0) >> 1);
        if mid == 0 {
            return Ok(None);
        }
        let house = &self
            .dex_registry
            .get(dex_registry::registry::Pdi(asset.pdi().0 as usize))
            .map_err(|_| OrderError::AssetOutOfRange(asset))?
            .clearinghouse;
        let px = *house
            .oracle_prices
            .get(asset.local_index() as usize)
            .ok_or(OrderError::MissingOracle(asset))? as u64;
        let decimals = house
            .perp_meta
            .sz_decimals(asset)
            .map_err(OrderError::Metadata)?;
        let accounts = &house.funding.accounts;
        let position = |user: &Address| {
            accounts
                .get(user)
                .and_then(|a| a.positions.get(&asset.0))
                .map_or(0, |p| p.size)
        };
        let mut selected = Vec::new();
        let owners = self
            .open_orders
            .perp_stored
            .range_mut((asset, [0; 20])..=(asset, [0xff; 20]));
        for (&(_, user), orders) in owners {
            for (&oid, row) in orders.iter_mut() {
                let order = &mut row.order;
                let sell = order.side == Side::Ask;
                let size = order.sz.0;
                let chosen = match &mut row.rule {
                    PerpTriggerRule::Fixed { condition, .. } => {
                        row.parent_oid.is_none() && condition.should_trigger(order.side, Px(px))
                    }
                    PerpTriggerRule::Trailing {
                        activation,
                        retracement,
                        best,
                        ..
                    } => {
                        // 0x591c831..0x591c84c and 0x591c8f8..0x591c913.
                        let affordable =
                            u128::from(px) * u128::from(size) <= u128::from(u64::MAX / 10);
                        let reached = |level: u64| px == level || ((px < level) != sell);
                        if best.0 == 0 {
                            if activation.0 != 0 && reached(activation.0) && affordable {
                                *best = Px(px);
                            }
                            continue;
                        }
                        if reached(best.0) && affordable {
                            *best = Px(px);
                        }
                        let trigger = retracement.trigger_price(order.side, *best).0;
                        if trigger == 0 {
                            continue;
                        }
                        order.limit_px = Px(stored_limit(trigger, order.side, decimals));
                        trigger == px || ((trigger < px) != sell)
                    }
                };
                if !chosen {
                    continue;
                }
                let unspecified = matches!(
                    row.rule,
                    PerpTriggerRule::Fixed {
                        unspecified: true,
                        ..
                    }
                );
                let given = if unspecified { None } else { Some(size) };
                let key = if row.order.reduce_only {
                    let held = position(&user);
                    if held == 0 || (held > 0) != sell {
                        0
                    } else {
                        given.map_or(held.unsigned_abs(), |s| s.min(held.unsigned_abs()))
                    }
                } else {
                    given.unwrap_or(0)
                };
                selected.push((key, user, oid));
            }
        }
        // 0x53ee570 (fewer than 21 rows) and the slot 0x64e5b30 sort stably.
        selected.sort_by_key(|&(key, ..)| key);
        Ok(Some(PerpStoredScan {
            mid,
            price: px,
            asset,
            selected: selected
                .into_iter()
                .map(|(_, user, oid)| (user, oid))
                .collect(),
        }))
    }
}

/// 0x591ca46..0x591cb6b: the trigger moved by 0.9 (sell) or 1.1 (buy), on
/// the tick, one tick up for a sell, saturating, at least one.
fn stored_limit(trigger: u64, side: Side, decimals: u8) -> u64 {
    let factor = if side == Side::Ask { 0.9 } else { 1.1 };
    let rounded = ((trigger as f64 * factor).round() as u64).max(1);
    let tick = tick_size(rounded, decimals).expect("validated decimals");
    let steps = rounded / tick;
    let steps = if side == Side::Ask {
        steps.checked_add(1).unwrap_or(u64::MAX)
    } else {
        steps
    };
    steps.checked_mul(tick).unwrap_or(u64::MAX).max(1)
}
