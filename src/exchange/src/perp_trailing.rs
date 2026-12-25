//! Trailing-stop orders: placement as node #115's 0x5569000 does it (the
//! shaper 0x5a21510, then the insertion 0x5919fc0), with the exchange's
//! trailing counters. Observed by running both whole in tools/x86_115.py
//! (RE-006-i3915-trailing-activation); the shaper's rule table is
//! RE-006-order-price-shape-115. Activation is in `perp_activation`.
//!
//! The shaper takes the mark price `row` as the reference unless an
//! activation price is given and not yet passed. It moves the reference by
//! the retracement (status 0xde when a sell price amount leaves nothing or a
//! buy amount overflows), derives the limit price as a market order would
//! (x0.9 or x1.1, on the tick, one tick up for a sell), then checks the
//! largest value (0x6d), the available amount (0x6c), the minimum value
//! (0xc8) and the price band (0x63). The insertion refuses a user with ten
//! trailing orders (0xe0), an exchange total at its limit (0xdf) and the
//! open-order cap (0xc8), then keeps the order in its owner's order map under
//! a new order ID. A refused placement takes no ID.
//!
//! Not modelled (never reached in the vectors): the user test 0x19c, the
//! reference lookup 0x5aed270, the gate 0x64e5a98 that skips the minimum
//! value (taken as closed), and the time test 0x78.
use crate::{
    orchestrator::Exchange,
    perp_stored_status::{PerpTriggerRule, Retracement},
    perp_trigger_cleanup::PerpStoredOrder,
    trading::{market_bound, notional_cap, OrderContext, OrderError},
    Address,
};
use node115_assets::{PerpAsset, Px, Side, Sz};
use node115_orderbook::{
    mid_market_order_builder::tick_size,
    order_band_gates::{perp_outcome, GateOutcome},
    tif_name_codec::Tif,
    InsertOrderRequest, OrderDescription,
};
use std::collections::BTreeMap;
use vaults::deposit::PROTECTED_VAULT_SET_B;

/// A user with this many trailing orders gets 0xe0 (0x591a197: count > 9).
pub const TRAILING_PER_USER: u64 = 10;

/// Exchange +0xa38 (per-user counts), +0xa60 (limit) and +0xa68 (total).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TrailingCounts {
    pub limit: u64,
    pub total: u64,
    pub per_user: BTreeMap<Address, u64>,
}

impl TrailingCounts {
    /// An activated trailing order that rests stays counted
    /// (RE-006-i3915-trailing-scan, `rest_then_cancel`): 0x5913430 takes
    /// the count off only when an order of kind 10 leaves.
    pub(crate) fn hold(&mut self, user: Address) {
        self.total += 1;
        *self.per_user.entry(user).or_default() += 1;
    }

    /// One order left the book (activation or cancel). A user row goes
    /// when its count reaches zero.
    pub(crate) fn release(&mut self, user: Address) {
        self.total = self.total.saturating_sub(1);
        if let Some(count) = self.per_user.get_mut(&user) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                self.per_user.remove(&user);
            }
        }
    }
}

/// The request 0x514a080 builds for 0x5569000 (0x514a99a..0x514a9de).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TrailingRequest {
    pub asset: PerpAsset,
    pub retracement: Retracement,
    pub size: u64,
    /// Zero (absent) or the price at which trailing starts.
    pub activation: u64,
    pub side: Side,
    pub reduce_only: bool,
}

impl Exchange {
    /// Place a trailing-stop order of `user` (0x5569000). Returns its
    /// order ID, or the status word of the refusal.
    pub fn place_perp_trailing(
        &mut self,
        user: Address,
        request: TrailingRequest,
        context: &OrderContext,
    ) -> Result<u64, OrderError> {
        let TrailingRequest {
            asset,
            retracement,
            size,
            activation,
            side,
            reduce_only,
        } = request;
        let sell = side == Side::Ask;
        let state = &self
            .dex_registry
            .get(dex_registry::registry::Pdi(asset.pdi().0 as usize))
            .map_err(|_| OrderError::AssetOutOfRange(asset))?
            .clearinghouse;
        let index = asset.local_index() as usize;
        let row = *state
            .oracle_prices
            .get(index)
            .ok_or(OrderError::MissingOracle(asset))? as u64;
        let decimals = state.perp_meta.sz_decimals(asset).map_err(OrderError::Metadata)?;
        // The mark row is both reference and best when the activation is
        // absent or already passed (0x5a2167e..0x5a21696).
        let given = if activation == 0 { row } else { activation };
        let immediate = given == row || ((row < given) ^ sell);
        let (reference, best) = if immediate { (row, row) } else { (given, 0) };
        let moved = retracement.trigger_price(side, Px(reference)).0;
        if moved == 0 {
            return Err(OrderError::Status(0xde));
        }
        let price = market_bound(moved, side, |rounded| {
            tick_size(rounded, decimals).expect("validated decimals")
        });
        let top = row.max(price).max(moved);
        if u128::from(top) * u128::from(size) > u128::from(u64::MAX / 10) {
            return Err(OrderError::Status(0x6d));
        }
        let exempt = PROTECTED_VAULT_SET_B.contains(&user);
        let risk = *context
            .markets
            .get(&asset)
            .ok_or(OrderError::MissingRisk(asset))?;
        let available = notional_cap(risk.first_tier_leverage, exempt, 10);
        let value = u128::from(price) * u128::from(size);
        if value > u128::from(available) {
            return Err(OrderError::Notional {
                limit_bits: (available as f64 / 1e6).to_bits(),
            });
        }
        // The minimum value tests the limit price moved to the best bid
        // (sell, the larger) or ask (buy, the smaller) when that side has
        // one: 0x5aed180 reads them through 0x50eb690, the best-price read
        // of the activation (0x5a21b8a..0x5a21cfb).
        let (bid, ask) = self.perp_books.bbo(&asset);
        let chosen = match side {
            Side::Ask => bid.map_or(price, |b| price.max(b.0)),
            Side::Bid => ask.map_or(price, |a| price.min(a.0)),
        };
        let worth = u128::from(chosen) * u128::from(size);
        let system = user == [0xff; 20] || user == [0xee; 20];
        if worth > 0x7fff_ffff_ffff_fffe || (worth <= 9_999_999 && !system) {
            return Err(OrderError::Status(0xc8));
        }
        if let GateOutcome::BandRefused { payload_bits } =
            perp_outcome(u64::from(exempt), price, moved, context.band)
        {
            return Err(OrderError::Band {
                percent_bits: payload_bits,
            });
        }

        // The insertion 0x5919fc0.
        let counts = &self.open_orders.perp_trailing;
        if counts.per_user.get(&user).copied().unwrap_or(0) >= TRAILING_PER_USER {
            return Err(OrderError::Status(0xe0));
        }
        if counts.total >= counts.limit {
            return Err(OrderError::Status(0xdf));
        }
        if !self.open_orders.allows_rest(user, reduce_only) {
            return Err(OrderError::Status(0xc8));
        }
        let oid = self.next_order_id;
        self.next_order_id = oid.saturating_add(1);
        let stored = PerpStoredOrder {
            order: InsertOrderRequest {
                oid,
                user,
                side,
                limit_px: Px(price),
                sz: Sz(size),
                tif: Tif::Gtc,
                reduce_only,
                timestamp: context.now.unix_millis(),
                cloid: None,
                builder: None,
            },
            rule: PerpTriggerRule::Trailing {
                activation: Px(activation),
                retracement,
                best: Px(best),
                description: OrderDescription::TrailingStopMarket,
            },
            parent_oid: None,
            peer_oid: None,
            child_oids: vec![],
        };
        self.open_orders
            .perp_stored
            .entry((asset, user))
            .or_default()
            .insert(oid, stored);
        *self.open_orders.counts.entry(user).or_default() += 1;
        let counts = &mut self.open_orders.perp_trailing;
        counts.total += 1;
        *counts.per_user.entry(user).or_default() += 1;
        self.perp_books.entry_or_default(asset).note_owner(user);
        Ok(oid)
    }
}
