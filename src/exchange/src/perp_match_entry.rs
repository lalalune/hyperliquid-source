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
use node115_assets::{PerpAsset, Px, Side, Sz};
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
    /// Activated trigger orders still resting, with their description
    /// (RE-006-i3915-trigger-activation). Their closing status carries it.
    pub perp_triggered: BTreeMap<(PerpAsset, u64), node115_orderbook::OrderDescription>,
    /// Trailing-order counters at exchange +0xa38/+0xa60/+0xa68
    /// (RE-006-i3915-trailing-activation).
    pub perp_trailing: crate::perp_trailing::TrailingCounts,
}

impl OpenOrderState {
    // 0x2a82220, descriptor kind one, without a preset ID. With one (byte
    // +0xb8, tested at 0x54952b8 in the copy 0x5495210) any count passes: an
    // activated order is counted already (RE-006-i3915-linked-orders).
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

    // 0x58fc9ba -> 0x5495210 (descriptor kind 0; 0x549531f rejects any order
    // whose type tag at +0x19 != 2 before checking the privileged 10,000 cap
    // or volume-based cap). Trigger orders therefore allow only
    // count < BASE_OPEN_ORDER_CAP or the system address [0xff; 20].
    pub(crate) fn allows_trigger_store(&self, user: Address) -> bool {
        let count = self.counts.get(&user).copied().unwrap_or(0);
        count < BASE_OPEN_ORDER_CAP || user == [0xff; 20]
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

#[derive(Clone, Debug, PartialEq, Eq)]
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

    /// After exhausting crossing levels, return the candidate for resting risk.
    /// The caller supplies the live size and whether the sweep recorded any fills.
    /// None closes the order. Earlier forced stops are outside this path.
    pub fn perp_remainder_entry(
        &self,
        entry: PerpMatchEntry,
        remaining: Sz,
        has_fills: bool,
        context: &OrderContext,
    ) -> Result<Option<PerpMatchEntry>, OrderError> {
        self.remainder_entry(entry, remaining, has_fills, context, false)
    }

    /// `preset`: the order keeps its ID from the stored order it activates.
    pub(crate) fn remainder_entry(
        &self,
        mut entry: PerpMatchEntry,
        remaining: Sz,
        has_fills: bool,
        context: &OrderContext,
        preset: bool,
    ) -> Result<Option<PerpMatchEntry>, OrderError> {
        let order = &mut entry.pending.order;
        if context.user != order.user || remaining.0 > order.lots {
            return Err(OrderError::InvalidLayout);
        }
        // 0x23ee2c3, 0x23ee302 and 0x23ee3b5 test the record count,
        // independently of the live quantity at rsp+0x758.
        let close = |reason| {
            if has_fills {
                Ok(None)
            } else {
                Err(order.asset.rejection((1_u64 << 63) | reason))
            }
        };
        if order.immediate || remaining.0 == 0 {
            return close(8);
        }
        if !preset && !self.open_orders.allows_rest(order.user, order.reduce_only) {
            return close(24);
        }
        entry.price = Px(order.price);
        if !self.perp_price_allowed(order.asset, order.side, entry.price, context)? {
            return close(19);
        }
        // 0x23edfd1..0x23edfe9 keeps the original request in the second lane.
        order.crosses = false;
        order.lots = remaining.0;
        Ok(Some(entry))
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
            let mut entry = PerpMatchEntry {
                pending,
                price: Px(order.price),
                requested_lots: if request.order.lots == 0 {
                    order.lots
                } else {
                    request.order.lots
                },
            };
            if would_cross(order.side, entry.price, opposite) {
                entry.price = opposite.ok_or(OrderError::InvalidLayout)?;
                if !ex.perp_price_allowed(order.asset, order.side, entry.price, inputs.context)? {
                    return Err(order.asset.rejection((1 << 63) | 19));
                }
            } else {
                entry = ex
                    .perp_remainder_entry(entry, Sz(order.lots), false, inputs.context)?
                    .ok_or(OrderError::InvalidLayout)?;
            }
            proceed(ex, entry)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{orchestrator::PerpDexClearinghouse, perp_pretrade::PerpRiskOrder};
    use node115_orderbook::tif_name_codec::Tif;

    #[test]
    fn remainder_after_last_level_uses_fill_presence_and_original_limit() {
        let mut ex = Exchange::new();
        let user = [7; 20];
        let asset = PerpAsset(0);
        let now = ExchangeTime::from_words([0x7fff_d6de, 0, 0]).unwrap();
        let context = OrderContext {
            user,
            markets: BTreeMap::new(),
            band: 0.25,
            account_mode: 2,
            now,
            activation_time: now,
            activation_counter: 0,
            counter: 0,
            base_counter: 0,
        };
        let mut entry = PerpMatchEntry {
            pending: PerpBookOrder {
                oid: 777,
                builder: None,
                order: PerpRiskOrder {
                    asset,
                    user,
                    lots: 10,
                    price: 125,
                    side: Side::Bid,
                    immediate: true,
                    crosses: true,
                    risk_flag: false,
                    reduce_only: true,
                    tif: Tif::Ioc,
                    timestamp: 0,
                    client_id: None,
                    bid: 0,
                },
            },
            price: Px(100),
            requested_lots: 15,
        };
        let decide = |ex: &Exchange, entry: &PerpMatchEntry, left, filled| {
            ex.perp_remainder_entry(entry.clone(), Sz(left), filled, &context)
        };
        let rejected = |reason| Err(asset.rejection((1_u64 << 63) | reason));
        assert_eq!(decide(&ex, &entry, 10, false), rejected(8));
        assert_eq!(decide(&ex, &entry, 4, false), rejected(8));
        assert_eq!(decide(&ex, &entry, 4, true), Ok(None));

        entry.pending.order.immediate = false;
        entry.pending.order.tif = Tif::Gtc;
        assert_eq!(decide(&ex, &entry, 0, true), Ok(None));
        ex.open_orders.counts.insert(user, 1000);
        assert_eq!(decide(&ex, &entry, 10, false), rejected(24));
        assert_eq!(decide(&ex, &entry, 4, true), Ok(None));
        ex.open_orders.counts.insert(user, 999);
        // A missing local input is never a target rejection.
        assert_eq!(decide(&ex, &entry, 4, true), Err(OrderError::InvalidLayout));

        let mut house = PerpDexClearinghouse::default();
        house.order_caps.reference_prices.insert(asset, 100);
        house.match_bands.insert(
            asset,
            MatchBands {
                normal: Some(0.25),
                ..Default::default()
            },
        );
        ex.dex_registry
            .register_main(
                DexMetadata::Main {
                    asset_to_recent_oi: vec![],
                    override_max_oi_per_second: vec![],
                    reset_recent_oi_bucket_guard: Default::default(),
                    assets_at_open_interest_cap: Default::default(),
                },
                house,
            )
            .unwrap();
        let mut expected = entry.clone();
        expected.pending.order.crosses = false;
        expected.pending.order.lots = 4;
        expected.price = Px(125);
        assert_eq!(decide(&ex, &entry, 4, true), Ok(Some(expected)));
        assert_eq!(decide(&ex, &entry, 11, true), Err(OrderError::InvalidLayout));
        entry.pending.order.price = 126;
        assert_eq!(decide(&ex, &entry, 10, false), rejected(19));
        assert_eq!(decide(&ex, &entry, 4, true), Ok(None));
    }
}
