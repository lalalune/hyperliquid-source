//! Resting branch after the price gate on Linux node #115.
//! RE-010-node115-exchange-perp-rest-risk, 0x44875a0 and 0x4483bb0.
use crate::{
    orchestrator::Exchange,
    perp_match_entry::PerpMatchEntry,
    perp_order_ids::PerpInsertion,
    perp_pretrade::PerpPretrade,
    placement::PlacementRequest,
    placement_accounts::AccountMarket,
    trading::{OrderContext, OrderError},
};
use clearinghouse::leverage_aggregate::{Row, User};
use dex_registry::registry::Pdi;
use node115_assets::{OverflowSink, PerpAsset, Px, Side, Sz};
use node115_orderbook::{
    tif_name_codec::Tif, would_cross, CancelError, FillEvent, InsertError, InsertOrderRequest,
    OrderRecord, OrderRelations, UnboundedRiskOracle,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RestInsertError {
    InvalidEntry,
    Book(InsertError),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RestCancelError {
    Book(CancelError),
    /// The order was unlinked before a missing or invalid risk snapshot
    /// prevented release. Retrying the book cancellation cannot repair it.
    AfterUnlink(OrderError),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PerpFillError {
    InvalidFill,
    Book(InsertError),
    /// The trade already changed the book. Do not retry the fill.
    AfterUnlink(OrderError),
}

/// Pair returned in RAX and RDX by 0x447fe90.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TradeLimits {
    pub first: u64,
    pub second: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RestOverflow {
    Value,
    Quantity,
    Aggregate,
}

fn product(a: u64, b: u64) -> Option<u64> {
    a.checked_mul(b).filter(|&v| v < i64::MAX as u64)
}

impl TradeLimits {
    fn check(self, entry: &PerpMatchEntry, oracle: u64) -> Result<(), OrderError> {
        let order = entry.pending.order;
        let required = product(order.price, order.lots);
        let covers = |lots| {
            (order.reduce_only && lots >= order.lots)
                || matches!((product(oracle,lots),required),(Some(value),Some(min)) if value>=min)
        };
        if covers(self.first) {
            return Ok(());
        }
        let reason = if covers(self.second) { 4 } else { 3 };
        Err(order.asset.rejection((1 << 63) | reason))
    }
}

// 0x4483e69 and 0x4484022 select the larger exposure before and after
// appending. The opposite side deducts twice the current position. Divide
// before scaling the remaining quantity to preserve integer truncation.
pub(crate) fn margin(row: &Row) -> Result<u64, OrderError> {
    let side = usize::from(row.size <= 0);
    let other = 1 - side;
    let amount = row.side_values[other];
    let quantity = row.side_quantities[other];
    let opposite = || {
        if quantity == 0 || quantity > amount {
            return None;
        }
        let position = row.size.unsigned_abs();
        let value = product(row.price, position)?;
        let remaining = quantity.checked_sub(position.saturating_mul(2))?;
        let at_oracle = amount.checked_sub(value * 2)?;
        let at_average = product(amount / quantity, remaining)?;
        Some(at_average.min(at_oracle))
    };
    let exposure = row.side_values[side].max(opposite().unwrap_or_default());
    exposure
        .checked_div(u64::from(row.leverage))
        .ok_or(OrderError::InvalidLayout)
}

fn add_signed(
    base: u64,
    change: u64,
    kind: RestOverflow,
    report: &mut impl FnMut(RestOverflow),
) -> u64 {
    match base.checked_add(change) {
        Some(sum) if sum <= i64::MAX as u64 => sum,
        _ => {
            report(kind);
            i64::MAX as u64
        }
    }
}

struct RestDelta {
    user: crate::Address,
    asset: PerpAsset,
    side: Side,
    price: Px,
    lots: Sz,
}

impl RestDelta {
    fn reservation(asset: PerpAsset, order: &OrderRecord) -> Self {
        Self {
            user: order.user,
            asset,
            side: order.side,
            price: order.limit_px,
            lots: order.orig_sz,
        }
    }
}

impl Exchange {
    /// Reach the first maker, or reserve the non-crossing order's margin.
    /// A late risk rejection consumes the additional rejection ID.
    pub fn stage_perp_limit(
        &mut self,
        request: &PlacementRequest<'_, PerpAsset>,
        inputs: PerpPretrade<'_>,
        capacity: impl FnOnce(&Self, &PerpMatchEntry) -> Result<TradeLimits, OrderError>,
        report: impl FnMut(RestOverflow),
    ) -> Result<PerpInsertion<PerpMatchEntry>, OrderError> {
        self.with_perp_entry(request, inputs, |ex, entry| {
            if !entry.pending.order.crosses {
                let limits = capacity(ex, &entry)?;
                ex.reserve_perp_rest(&entry, inputs.context, limits, report)?;
            }
            Ok(entry)
        })
    }

    /// 0x23ee00b. The caller provides the two size limits for this
    /// candidate. The open-order margin row is shared with leverage changes.
    pub fn reserve_perp_rest(
        &mut self,
        entry: &PerpMatchEntry,
        context: &OrderContext,
        limits: TradeLimits,
        report: impl FnMut(RestOverflow),
    ) -> Result<(), OrderError> {
        let order = entry.pending.order;
        let asset = order.asset;
        let user = order.user;
        if context.user != user
            || order.crosses
            || order.immediate
            || order.price != entry.price.0
            || order.lots == 0
            || entry.requested_lots < order.lots
            || entry.requested_lots > i64::MAX as u64
        {
            return Err(OrderError::InvalidLayout);
        }
        let delta = RestDelta {
            user,
            asset,
            side: order.side,
            price: entry.price,
            lots: Sz(entry.requested_lots),
        };
        self.update_rest(delta, Some((entry, context, limits)), report)
    }

    /// Append a non-crossing entry after stage_perp_limit has reserved
    /// its margin. Errors leave that reservation with the caller.
    pub fn insert_reserved_perp_rest(
        &mut self,
        entry: &PerpMatchEntry,
        sink: &mut impl OverflowSink,
    ) -> Result<(), RestInsertError> {
        let pending = &entry.pending;
        let order = pending.order;
        let opposite = self
            .perp_books
            .get(&order.asset)
            .and_then(|book| book.best_px(order.side.opposite()));
        if order.crosses
            || order.immediate
            || order.price != entry.price.0
            || entry.requested_lots < order.lots
            || entry.requested_lots > i64::MAX as u64
            || would_cross(order.side, entry.price, opposite)
        {
            return Err(RestInsertError::InvalidEntry);
        }

        // The price check above excludes the matching loop, so insertion
        // cannot consult a fill oracle or consume any opposing liquidity.
        let book = self.perp_books.entry_or_default(order.asset);
        book.insert_order(
            pending.as_book_request(),
            &mut UnboundedRiskOracle::default(),
            sink,
        )
        .map_err(RestInsertError::Book)?;
        // 0x23ee1e8..0x23ee200 sets +0xe0 and +0xe8 independently.
        // Only the live size contributes to level and book totals.
        let record = book
            .find_order_mut(&order.user, pending.oid)
            .expect("successful non-crossing insertion must rest");
        record.orig_sz = Sz(entry.requested_lots);

        // 0x23eebce calls 0x23fcb20 after indexing the slot. Account
        // +0x20 is shared across markets and read by the next admission.
        let count = self.open_orders.counts.entry(order.user).or_default();
        *count = count.saturating_add(1);
        Ok(())
    }

    /// Apply one already risk-approved ordinary fill to the book and
    /// resting ledger. The caller owns taker remainder, position settlement
    /// and fees. A replayed partial fill is a new fill, not idempotent.
    pub fn apply_perp_fill(
        &mut self,
        asset: PerpAsset,
        fill: FillEvent,
        sink: &mut impl OverflowSink,
        report: impl FnMut(RestOverflow),
    ) -> Result<(), PerpFillError> {
        use node115_fees::vlm::is_privileged_open_order_address;
        let book = self
            .perp_books
            .get_mut(&asset)
            .ok_or(PerpFillError::InvalidFill)?;
        let maker = book
            .get_order(fill.maker_oid)
            .ok_or(PerpFillError::InvalidFill)?;
        if maker.user != fill.maker
            || maker.side == fill.taker_side
            || maker.limit_px != fill.px
            || maker.prev.is_some()
            || book.best_px(maker.side) != Some(fill.px)
            || maker.reduce_only
            || maker.parent_oid.is_some()
            || maker.peer_oid.is_some()
            || !maker.child_oids.is_empty()
            || fill.sz.0 == 0
            || fill.sz > maker.sz
            || fill.taker == maker.user
            || (is_privileged_open_order_address(&fill.taker)
                && is_privileged_open_order_address(&maker.user))
        {
            return Err(PerpFillError::InvalidFill);
        }

        // A slice bounded by the FIFO head cannot rest or sweep a second
        // maker. Keep its original reservation across the book unlink.
        let removal = (fill.sz == maker.sz).then(|| {
            (
                RestDelta::reservation(asset, maker),
                book.open_order_count(&maker.user),
            )
        });
        // This IOC only applies an approved fill. It never quotes fees or rests.
        let slice = InsertOrderRequest {
            oid: fill.taker_oid,
            user: fill.taker,
            side: fill.taker_side,
            limit_px: fill.px,
            sz: fill.sz,
            tif: Tif::Ioc,
            reduce_only: false,
            timestamp: 0,
            cloid: None,
            builder: None,
        };
        let outcome = book
            .insert_order(slice, &mut UnboundedRiskOracle::default(), sink)
            .map_err(PerpFillError::Book)?;
        debug_assert_eq!(outcome.fills, [fill]);
        // 0x23ed5d3 queues only zero remainders for 0x23edc8e.
        if let Some((delta, before)) = removal {
            let after = book.open_order_count(&fill.maker);
            self.finish_perp_removal(delta, before, after, report)
                .map_err(PerpFillError::AfterUnlink)?;
        }
        Ok(())
    }

    /// Book and ledger effects of an ordinary perpetual cancellation.
    /// Linked-order traversal, secondary indexes and event delivery
    /// belong to the enclosing handler.
    pub fn cancel_perp_rest(
        &mut self,
        asset: PerpAsset,
        user: &crate::Address,
        oid: u64,
        sink: &mut impl OverflowSink,
        report: impl FnMut(RestOverflow),
    ) -> Result<OrderRecord, RestCancelError> {
        let book = self
            .perp_books
            .get_mut(&asset)
            .ok_or(RestCancelError::Book(CancelError::NotFound))?;
        let before = book.open_order_count(user);
        // 0x2c68b28 forwards the exchange to 0x23cf921 (+0x60, +0xa58).
        let window = self
            .priority_window_seconds
            .map(|seconds| (self.block_time_ms, seconds));
        let removed = book
            .cancel_order_at(user, oid, window, sink)
            .map_err(RestCancelError::Book)?;
        let after = book.open_order_count(user);
        // An activated trailing order (kind 10) leaves the trailing counts
        // (0x5913430; RE-006-i3915-trailing-scan, `rest_then_cancel`).
        if self.open_orders.perp_triggered.remove(&(asset, oid))
            == Some(node115_orderbook::OrderDescription::TrailingStopMarket)
        {
            self.open_orders.perp_trailing.release(*user);
        }
        let delta = RestDelta::reservation(asset, &removed);
        self.finish_perp_removal(delta, before, after, report)
            .map_err(RestCancelError::AfterUnlink)?;
        Ok(removed)
    }

    fn finish_perp_removal(
        &mut self,
        delta: RestDelta,
        slots_before: u64,
        slots_after: u64,
        report: impl FnMut(RestOverflow),
    ) -> Result<(), OrderError> {
        // A cancel or single-head IOC can remove only the selected slot.
        // Both misses at 0x23d01a0/0x23d01f0 skip 0x23d025e but join release.
        if slots_after < slots_before {
            let count = self.open_orders.counts.entry(delta.user).or_default();
            *count = count.saturating_sub(1);
        }
        // 0x23cfea8 saves +0xe8 for R9 at 0x23d029c.
        self.release_perp_rest(
            delta.asset,
            delta.user,
            delta.side,
            delta.price,
            delta.lots,
            report,
        )
    }

    /// Release the original size saved at +0xe8 after an unlink (0x23d029c).
    /// Only a listed order had a count to remove at 0x23d025e.
    pub fn release_removed_perp_rest(
        &mut self,
        removed: &crate::perp_removal::PerpRemoval,
        listed: bool,
        report: impl FnMut(RestOverflow),
    ) -> Result<(), OrderError> {
        let order = &removed.order;
        if order.orig_sz.0 > i64::MAX as u64 || order.limit_px.0 > i64::MAX as u64 {
            return Err(OrderError::InvalidLayout);
        }
        if listed {
            let count = self.open_orders.counts.entry(order.user).or_default();
            *count = count.saturating_sub(1);
        }
        self.release_perp_rest(
            removed.asset, order.user, order.side, order.limit_px, order.orig_sz, report,
        )
    }

    /// Release the specified resting quantity (0x4487db0). The caller
    /// supplies the book limit price, independent of the current mark.
    pub fn release_perp_rest(
        &mut self,
        asset: PerpAsset,
        user: crate::Address,
        side: Side,
        price: Px,
        lots: Sz,
        report: impl FnMut(RestOverflow),
    ) -> Result<(), OrderError> {
        if lots.0 > i64::MAX as u64 {
            return Err(OrderError::InvalidLayout);
        }
        self.update_rest(
            RestDelta {
                user,
                asset,
                side,
                price,
                lots,
            },
            None,
            report,
        )
    }

    fn update_rest(
        &mut self,
        delta: RestDelta,
        reservation: Option<(&PerpMatchEntry, &OrderContext, TradeLimits)>,
        mut report: impl FnMut(RestOverflow),
    ) -> Result<(), OrderError> {
        let RestDelta {
            user,
            asset,
            side,
            price: limit,
            lots: Sz(lots),
        } = delta;
        let house = &mut self
            .dex_registry
            .get_mut(Pdi(asset.pdi().0 as usize))
            .map_err(|_| OrderError::InvalidLayout)?
            .clearinghouse;
        let price = house
            .oracle_prices
            .get(asset.local_index() as usize)
            .copied()
            .and_then(|v| u64::try_from(v).ok())
            .ok_or(OrderError::MissingOracle(asset))?;
        if let Some((entry, _, limits)) = reservation {
            limits.check(entry, price)?;
        }
        let pos = house
            .funding
            .accounts
            .get(&user)
            .and_then(|v| v.positions.get(&asset.0));
        let (size, leverage) = if let Some(position) = pos {
            let terms = house
                .margin
                .terms
                .get(&(user, asset))
                .ok_or(OrderError::InvalidLayout)?;
            (position.size, terms.leverage)
        } else {
            let fallback = if let Some((_, context, _)) = reservation {
                context
                    .markets
                    .get(&asset)
                    .ok_or(OrderError::MissingRisk(asset))?
                    .first_tier_leverage
            } else {
                None
            };
            let tier = house
                .margin
                .table_ids
                .get(asset.local_index() as usize)
                .and_then(|&id| house.margin.tiers(id).ok())
                .and_then(|tiers| tiers.first().map(|t| t.margin.max_leverage))
                .or(fallback);
            (0, u32::from(tier.unwrap_or(3).min(20)))
        };
        // 0x4483bb0 never tests the leverage. From the rest entry a zero is
        // a divisor only at 0x4483f5e and 0x4483f73 (stored row) and at
        // 0x44840db and 0x44840e7 (row after the append), so `margin`
        // refuses at those two points. Release is not replayed with a zero
        // and keeps its refusal before the index.
        if leverage == 0 && reservation.is_none() {
            return Err(OrderError::InvalidLayout);
        }
        // 0x4487834 appends to the same +0xa8 user consulted for limits.
        // Keep an existing funding snapshot even on an asset miss.
        let index = if !house.margin.leverage_index.contains_key(&user)
            && house.funding.leverage_users.contains_key(&user)
        {
            &mut house.funding.leverage_users
        } else {
            &mut house.margin.leverage_index
        };
        let account = index.entry(user).or_insert_with(|| User {
            assets: Default::default(),
            aggregate: 0,
        });
        let row = account.assets.entry(asset.0).or_insert(Row {
            price,
            side_values: [0; 2],
            side_quantities: [0; 2],
            size,
            leverage,
        });
        let previous = margin(row)?;
        // The index entry already exists when 0x4483f82 tests the product.
        let Some(value) = limit.0.checked_mul(lots).filter(|&v| v <= i64::MAX as u64) else {
            return Ok(());
        };
        let side = usize::from(side == Side::Ask);
        // The stored value and quantity of the order's side are converted to
        // signed at 0x4483fb6 and 0x4483fd3 (`l1/src/qtys/mod.rs:847`, `:848`),
        // each just before its sum. #115 unwraps both conversions, so a
        // stored word past i64::MAX has no reply. The other side is not
        // converted. A value overflow is reported before the quantity is read.
        // The lots were converted first, at 0x4483bc8; both callers refuse
        // them before this point.
        let held = row.side_values[side];
        if held > i64::MAX as u64 {
            return Err(OrderError::InvalidLayout);
        }
        let next_value = if reservation.is_some() {
            Some(add_signed(held, value, RestOverflow::Value, &mut report))
        } else {
            held.checked_sub(value)
        };
        let quantity = row.side_quantities[side];
        if quantity > i64::MAX as u64 {
            return Err(OrderError::InvalidLayout);
        }
        let next_quantity = if reservation.is_some() {
            Some(add_signed(
                quantity,
                lots,
                RestOverflow::Quantity,
                &mut report,
            ))
        } else {
            quantity.checked_sub(lots)
        };
        // 0x4483feb branches before either store if either result is negative.
        let (Some(next_value), Some(next_quantity)) = (next_value, next_quantity) else {
            return Ok(());
        };
        row.side_values[side] = next_value;
        row.side_quantities[side] = next_quantity;
        row.price = price;
        row.size = size;
        row.leverage = leverage;
        let current = margin(row)?;
        // The order here differs from the leverage-change operation.
        let updated = account.aggregate.checked_add(current).unwrap_or_else(|| {
            report(RestOverflow::Aggregate);
            u64::MAX
        });
        account.aggregate = updated.checked_sub(previous).unwrap_or_else(|| {
            report(RestOverflow::Aggregate);
            0
        });
        // 0x4484266 tests all four counters. An aggregate for other
        // exposure keeps the user alive even after the last row is gone.
        if row.side_quantities == [0; 2] && row.side_values == [0; 2] {
            account.assets.remove(&asset.0);
            if account.assets.is_empty() && account.aggregate == 0 {
                index.remove(&user);
            }
        }
        Ok(())
    }
}
