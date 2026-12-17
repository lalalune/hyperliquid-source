//! First crossing level or resting candidate in the ordinary perpetual loop.
//! See RE-010-node115-exchange-perp-match-entry for the three node #115 paths.
use crate::{
    clock::ExchangeTime,
    orchestrator::Exchange,
    perp_order_ids::{PerpBookOrder, PerpInsertion},
    perp_pretrade::PerpPretrade,
    placement::PlacementRequest,
    placement_accounts::AccountMarket,
    trading::{OrderContext, OrderError},
    Address,
};
use action_dispatch::schedule_cancel::Volumes;
use dex_registry::{registry::Pdi, schema::DexMetadata};
use node115_assets::{PerpAsset, Px, Side};
use node115_fees::{open_order_limit, ScaledVlm, BASE_OPEN_ORDER_CAP};
use node115_orderbook::would_cross;
use std::{collections::BTreeMap, time::Duration};

/// Account +0x20 and the per-DEX and spot volume lanes at +0x50 and +0x40.
/// The counter covers all markets, including orders outside this book.
#[derive(Clone, Debug, Default)]
pub struct OpenOrderState {
    pub counts: BTreeMap<Address, u64>,
    /// Secondary order maps, including pending triggers, at user +0x20.
    pub perp_stored: BTreeMap<(PerpAsset, Address), crate::perp_trigger_cleanup::PerpUserOrders>,
    pub volumes: Volumes,
}

impl OpenOrderState {
    // 0x2a82220, descriptor kind one, without a preset ID.
    pub(crate) fn allows_rest(&self, user: Address, reduce_only: bool) -> bool {
        let count = self.counts.get(&user).copied().unwrap_or(0);
        if count < BASE_OPEN_ORDER_CAP || user == [0xff; 20] {
            return true;
        }
        if reduce_only {
            return false;
        }
        let volume = self.volumes.aggregate(user);
        count < open_order_limit(&user, ScaledVlm(volume.scaled))
    }
}

/// Per-asset projection of the +0x1c market flag, oracle +0x40/+0x50
/// and the optional widths at clearinghouse +0x318, +0x338, +0x358.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct MatchBands {
    pub flagged: bool,
    pub timed_price: Option<(Px, ExchangeTime)>,
    pub normal: Option<f64>,
    pub primary: Option<f64>,
    pub secondary: Option<f64>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PerpMatchEntry {
    pub pending: PerpBookOrder,
    /// First opposing price for a cross, otherwise the original limit.
    pub price: Px,
    /// Resting risk +8. Zero-size reductions use the full position.
    /// The effective quantity at +0 remains in pending.order.lots.
    pub requested_lots: u64,
}

fn within(side: Side, price: Px, reference: u64, width: f64) -> bool {
    let delta = price.0 as f64 / reference as f64 - 1.0;
    let adverse = if side == Side::Ask { -delta } else { delta };
    adverse <= width
}

impl Exchange {
    /// 0x4488e00, used both by the matching loop and by the resting branch.
    pub fn perp_price_allowed(
        &self,
        asset: PerpAsset,
        side: Side,
        price: Px,
        context: &OrderContext,
    ) -> Result<bool, OrderError> {
        let slot = self
            .dex_registry
            .get(Pdi(asset.pdi().0 as usize))
            .map_err(|_| OrderError::InvalidLayout)?;
        let house = &slot.clearinghouse;
        let main = matches!(slot.metadata, DexMetadata::Main { .. });
        let config = house.match_bands.get(&asset).copied().unwrap_or_default();
        let ttl = Duration::from_secs(if main { 60 } else { 1800 });
        let timed = config
            .timed_price
            .filter(|(p, t)| p.0 != 0 && context.now <= t.deadline(ttl))
            .map(|(p, _)| p.0);
        let mark = || {
            house
                .order_caps
                .reference_prices
                .get(&asset)
                .copied()
                .ok_or(OrderError::MissingOracle(asset))
        };
        let oracle = || {
            house
                .oracle_prices
                .get(asset.local_index() as usize)
                .copied()
                .and_then(|px| u64::try_from(px).ok())
                .ok_or(OrderError::MissingOracle(asset))
        };
        let dual = main && config.flagged;
        let first = match timed {
            Some(value) => value,
            None if !main || dual => oracle()?,
            None => mark()?,
        };
        let width = if dual {
            config.primary.unwrap_or(0.5)
        } else if let Some(width) = config.normal {
            width
        } else {
            let tier = context
                .markets
                .get(&asset)
                .ok_or(OrderError::MissingRisk(asset))?
                .first_tier_leverage;
            1.0 / f64::from(tier.unwrap_or(0).max(5))
        };
        if !within(side, price, first, width) {
            return Ok(false);
        }
        Ok(!dual || within(side, price, mark()?, config.secondary.unwrap_or(2.0)))
    }

    /// Stop just before the first maker step or the resting risk call.
    /// No fills or resting writes have taken place at this boundary.
    pub fn enter_perp_match(
        &mut self,
        request: &PlacementRequest<'_, PerpAsset>,
        inputs: PerpPretrade<'_>,
    ) -> Result<PerpInsertion<PerpMatchEntry>, OrderError> {
        self.with_perp_entry(request, inputs, |_, entry| Ok(entry))
    }

    pub(crate) fn with_perp_entry<T>(
        &mut self,
        request: &PlacementRequest<'_, PerpAsset>,
        inputs: PerpPretrade<'_>,
        proceed: impl FnOnce(&mut Self, PerpMatchEntry) -> Result<T, OrderError>,
    ) -> Result<PerpInsertion<T>, OrderError> {
        self.admit_perp_limit(request, inputs, |ex, pending| {
            let order = pending.order;
            let (bid, ask) = ex.perp_books.bbo(&order.asset);
            let opposite = match order.side {
                Side::Bid => ask,
                Side::Ask => bid,
            };
            let limit = Px(order.price);
            let price = if would_cross(order.side, limit, opposite) {
                opposite.ok_or(OrderError::InvalidLayout)?
            } else {
                if !ex.open_orders.allows_rest(order.user, order.reduce_only) {
                    return Err(order.asset.rejection((1 << 63) | 24));
                }
                limit
            };
            if !ex.perp_price_allowed(order.asset, order.side, price, inputs.context)? {
                return Err(order.asset.rejection((1 << 63) | 19));
            }
            let requested_lots = if request.order.lots == 0 {
                order.lots
            } else {
                request.order.lots
            };
            let entry = PerpMatchEntry {
                pending,
                price,
                requested_lots,
            };
            proceed(ex, entry)
        })
    }
}
