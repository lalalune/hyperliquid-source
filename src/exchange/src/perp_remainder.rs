//! Ordinary perpetual placement through the post-sweep remainder.
//! RE-010-node115-exchange-perp-remainder on Linux #115.
use crate::{
    orchestrator::Exchange,
    perp_fill_size::PerpMatchProgress,
    perp_links::{describe_children, PerpClosings, PerpStoredClosing},
    perp_match_entry::PerpMatchEntry,
    perp_order_ids::PerpInsertion,
    perp_pretrade::PerpPretrade,
    perp_removal::PerpRemoval,
    perp_rest_risk::{RestOverflow, TradeLimits},
    perp_status::PerpOrderStatus,
    perp_sweep::{PerpSweep, SweepContext},
    perp_trade_limits::TradeRequest,
    perp_trigger_cleanup::{reductions, PerpStoredOrder},
    placement::PlacementRequest,
    placement_accounts::AccountMarket,
    trading::{OrderContext, OrderError},
};
use action_dispatch::accounts::AccountState;
use action_wire::user::orders::Builder;
use node115_assets::{qtys::OverflowSink, PerpAsset, Px, Sz};
use node115_orderbook::{level_change_record::Record, OrderDescription, OrderRelations};
use std::collections::BTreeMap;

/// Live fee and builder inputs for a single prepared order.
pub struct PerpExecutionContext<'a, A = AccountState> {
    pub accounts: &'a mut A,
    pub mode: u8,
    /// Used by SpotExecutionContext. Perpetual orders carry their own terms.
    pub maker_builders: &'a BTreeMap<u64, Builder>,
}

/// The fields read from the sweep at 0x23ede29 and the late rejection arms.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PerpRemainder {
    pub remaining: Sz,
    pub traded: Sz,
    pub has_fills: bool,
    pub rest: bool,
}

impl From<&PerpSweep> for PerpRemainder {
    fn from(sweep: &PerpSweep) -> Self {
        Self {
            remaining: sweep.progress.remaining,
            traded: sweep.progress.traded,
            has_fills: !sweep.fills.is_empty(),
            rest: sweep.rest,
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum PerpDisposition {
    Resting(Record),
    /// Type 3 with status 1 at 0x23eef27. A fully filled order has zero unfilled lots.
    Closed {
        unfilled: Sz,
    },
}

#[derive(Debug, PartialEq)]
pub struct PerpExecution {
    pub entry: PerpMatchEntry,
    pub sweep: PerpSweep,
    pub removals: Vec<PerpRemoval>,
    pub disposition: PerpDisposition,
    /// Size replacements after disposition, in affected-owner order.
    pub reduce_changes: Vec<Record>,
    /// Stored orders closed, at their places among `statuses`: peers and
    /// children of the makers, then those with nothing left to reduce.
    pub stored: Vec<PerpStoredClosing>,
    /// Lengths of `removals` and `stored` when the order rested or closed.
    pub before_disposition: (usize, usize),
    /// Maker finalizations, any closed taker, then reduce-only cancellations.
    pub statuses: Vec<PerpOrderStatus>,
}

impl Exchange {
    pub(crate) fn perp_order_meta(&self, asset: PerpAsset) -> Result<&node115_assets::PerpMeta, OrderError> {
        let pdi = dex_registry::registry::Pdi(asset.pdi().0 as usize);
        self.dex_registry
            .get(pdi)
            .map(|dex| &dex.clearinghouse.perp_meta)
            .map_err(|_| OrderError::InvalidLayout)
    }

    pub(crate) fn perp_position(&self, asset: PerpAsset, user: &crate::Address) -> Result<i64, OrderError> {
        let pdi = dex_registry::registry::Pdi(asset.pdi().0 as usize);
        let dex = self
            .dex_registry
            .get(pdi)
            .map_err(|_| OrderError::InvalidLayout)?;
        let account = dex.clearinghouse.funding.accounts.get(user);
        Ok(account
            .and_then(|a| a.positions.get(&asset.0))
            .map_or(0, |p| p.size))
    }

    /// Consume the post-sweep flags after maker removal, before secondary
    /// reduce-only reconciliation. The reservation uses the original size.
    pub fn finish_perp_remainder(
        &mut self,
        entry: PerpMatchEntry,
        after: PerpRemainder,
        context: &OrderContext,
        capacity: impl FnOnce(&Self, &PerpMatchEntry) -> Result<TradeLimits, OrderError>,
        sink: &mut impl OverflowSink,
        report: impl FnMut(RestOverflow),
    ) -> Result<PerpDisposition, OrderError> {
        self.finish_remainder(entry, after, context, capacity, sink, report, false, &mut false)
    }

    /// `preset`: an activated order, whose place in the open-order count is
    /// taken. `unreserved` is set when the resting margin was refused.
    #[allow(clippy::too_many_arguments)]
    fn finish_remainder(
        &mut self,
        mut entry: PerpMatchEntry,
        after: PerpRemainder,
        context: &OrderContext,
        capacity: impl FnOnce(&Self, &PerpMatchEntry) -> Result<TradeLimits, OrderError>,
        sink: &mut impl OverflowSink,
        report: impl FnMut(RestOverflow),
        preset: bool,
        unreserved: &mut bool,
    ) -> Result<PerpDisposition, OrderError> {
        let order = entry.pending.order;
        let asset = order.asset;
        let reject = |reason| asset.rejection((1u64 << 63) | reason);
        if order.user != context.user || after.remaining.0 > order.lots {
            return Err(OrderError::InvalidLayout);
        }
        if after.rest {
            // A match uses the opposing price. Resting admission starts
            // over at the taker's limit after releasing makers' reservations.
            entry.price = Px(order.price);
            entry.pending.order.lots = after.remaining.0;
            entry.pending.order.crosses = false;
            let admission = if !preset && !self.open_orders.allows_rest(order.user, order.reduce_only) {
                Err(reject(24))
            } else if !self.perp_price_allowed(asset, order.side, entry.price, context)? {
                Err(reject(19))
            } else {
                let limits = capacity(self, &entry)?;
                let reserved = self.reserve_perp_rest(&entry, context, limits, report);
                *unreserved = matches!(reserved, Err(OrderError::Market { .. }));
                reserved
            };
            match admission {
                Ok(()) => {
                    return self
                        .append_perp_rest(&entry, sink)
                        .map(PerpDisposition::Resting)
                }
                Err(OrderError::Market { .. }) if after.has_fills => (),
                Err(error) => return Err(error),
            }
        } else if !after.has_fills {
            return Err(reject(8));
        }
        Ok(PerpDisposition::Closed {
            unfilled: Sz(order.lots).sat_sub(after.traded, sink),
        })
    }

    /// Execute a prepared ordinary limit against the live DEX and book.
    /// Seed the priority window for timed books with ordinary listed maker slots.
    /// Use this at the account-prepared boundary, before result collection.
    pub fn execute_perp_limit(
        &mut self,
        request: &PlacementRequest<'_, PerpAsset>,
        inputs: PerpPretrade<'_>,
        mut execution: PerpExecutionContext<'_, impl crate::perp_retry::MatchAccounts>,
        sink: &mut impl OverflowSink,
        mut report: impl FnMut(RestOverflow),
    ) -> Result<PerpInsertion<PerpExecution>, OrderError> {
        let mut unlinked = None;
        let mut result = self.with_perp_entry(request, inputs, |ex, entry| {
            ex.run_perp_entry(
                entry,
                request.order.lots,
                request.builder,
                inputs.context,
                &mut execution,
                sink,
                &mut report,
                &mut unlinked,
                None,
            )
        });
        if let (
            Ok(PerpInsertion::Rejected {
                removals,
                statuses,
                stored,
                ..
            }),
            Some(rows),
        ) = (&mut result, unlinked)
        {
            (*removals, *statuses, *stored) = (rows.removals, rows.statuses, rows.stored);
        }
        result
    }

    /// Match an admitted entry, finalize removed makers, rest or close the
    /// remainder, then reconcile reduce-only and stored orders. `lots` is
    /// the size of the original request (zero for an unspecified size).
    /// When the remainder is refused, the removals already made are left in
    /// `unlinked`. `prior` is the stored order being activated, as it was
    /// before the call. The live one stays in its owner's map throughout, so
    /// a cancellation of its parent takes it along; the caller removes it.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn run_perp_entry(
        &mut self,
        entry: PerpMatchEntry,
        lots: u64,
        builder: Option<&Builder>,
        context: &OrderContext,
        execution: &mut PerpExecutionContext<'_, impl crate::perp_retry::MatchAccounts>,
        sink: &mut impl OverflowSink,
        mut report: impl FnMut(RestOverflow),
        unlinked: &mut Option<PerpClosings>,
        prior: Option<&PerpStoredOrder>,
    ) -> Result<PerpExecution, OrderError> {
        let ex = self;
        let order = entry.pending.order;
        let mut sweep = if order.crosses {
            ex.sweep_perp_levels(
                entry.clone(),
                SweepContext {
                    order: context,
                    accounts: &mut *execution.accounts,
                    mode: execution.mode,
                    maker_builders: execution.maker_builders,
                    taker_builder: builder,
                },
                sink,
            )?
        } else {
            PerpSweep {
                progress: PerpMatchProgress {
                    remaining: Sz(order.lots),
                    ..Default::default()
                },
                fills: vec![],
                rest: true,
            }
        };
        let mut closings = PerpClosings::default();
        if order.crosses {
            // An activated order that filled is the last maker to finish.
            let filled = prior
                .filter(|_| sweep.progress.remaining.is_zero())
                .map(|_| (order.user, entry.pending.oid));
            let rows =
                ex.unlink_perp_makers(order.asset, &sweep.progress, filled, order.timestamp, sink)?;
            ex.close_perp_orders(
                order.asset,
                rows,
                context.now,
                &mut closings,
                |ex, user| execution.accounts.publish(ex, order.asset, user),
                &mut report,
            )?;
        }
        let mut unreserved = false;
        let finished = ex.finish_remainder(
            entry.clone(),
            (&sweep).into(),
            context,
            |ex, candidate| ex.perp_trade_limits(TradeRequest::resting(candidate)),
            sink,
            &mut report,
            prior.is_some(),
            &mut unreserved,
        );
        if unreserved && prior.is_some() {
            // Without the margin to rest, the peer goes as after a fill.
            let rows = ex.unlink_perp_peer(
                order.asset,
                &order.user,
                entry.pending.oid,
                order.timestamp,
                sink,
            )?;
            ex.close_perp_orders(
                order.asset,
                rows,
                context.now,
                &mut closings,
                |ex, user| execution.accounts.publish(ex, order.asset, user),
                &mut report,
            )?;
        }
        let disposition = match finished {
            Ok(disposition) => disposition,
            Err(error) => {
                *unlinked = Some(closings);
                return Err(error);
            }
        };
        let before_disposition = (closings.removals.len(), closings.stored.len());
        let unspecified = lots == 0;
        match &disposition {
            PerpDisposition::Resting(_) => {
                sweep
                    .progress
                    .users
                    .record_rest(order.user, order.reduce_only);
                if unspecified {
                    ex.perp_books
                        .get_mut(&order.asset)
                        .and_then(|book| book.mark_size_unspecified(entry.pending.oid))
                        .ok_or(OrderError::InvalidLayout)?;
                }
                if let Some(prior) = prior {
                    // The resting order takes the links as they were before
                    // the call, also to orders that are gone since.
                    let row = ex
                        .perp_books
                        .get_mut(&order.asset)
                        .and_then(|book| book.find_order_mut(&order.user, prior.order.oid))
                        .ok_or(OrderError::InvalidLayout)?;
                    row.parent_oid = prior.parent_oid;
                    row.peer_oid = prior.peer_oid;
                    row.child_oids = prior.child_oids.clone();
                    let description = prior.rule.description();
                    ex.open_orders
                        .perp_triggered
                        .insert((order.asset, prior.order.oid), description);
                    if description == OrderDescription::TrailingStopMarket {
                        ex.open_orders.perp_trailing.hold(order.user);
                    }
                }
            }
            PerpDisposition::Closed { unfilled } => {
                let mut original = entry.pending.as_book_request();
                original.sz = Sz(entry.requested_lots);
                let mut closed = PerpOrderStatus::describe(
                    ex.perp_order_meta(order.asset)?,
                    order.asset,
                    &original,
                    *unfilled,
                    unspecified,
                    context.now,
                    1,
                )?;
                if let Some(prior) = prior {
                    // An activated order keeps its trigger description.
                    closed.description = prior.rule.description();
                    let meta = ex.perp_order_meta(order.asset)?;
                    let book = ex.perp_books.get(&order.asset).ok_or(OrderError::InvalidLayout)?;
                    let children = ex.open_orders.linked_children(
                        book,
                        order.asset,
                        &order.user,
                        &prior.child_oids,
                    )?;
                    closed.children =
                        describe_children(&children, meta, order.asset, 1, context.now)?;
                }
                closings.statuses.push(closed);
            }
        }
        let mut reduce_changes = vec![];
        for &user in &sweep.progress.users.affected {
            let position = ex.perp_position(order.asset, &user)?;
            let book = ex
                .perp_books
                .get_mut(&order.asset)
                .ok_or(OrderError::InvalidLayout)?;
            let mut pass = PerpMatchProgress::reconcile_reductions(
                book,
                order.asset,
                user,
                position,
                sink,
            )?;
            reduce_changes.append(&mut pass.changes);
            if !pass.cancellations.is_empty() {
                let rows =
                    ex.unlink_perp_makers(order.asset, &pass, None, order.timestamp, sink)?;
                ex.close_perp_orders(
                    order.asset,
                    rows,
                    context.now,
                    &mut closings,
                    |ex, user| execution.accounts.publish(ex, order.asset, user),
                    &mut report,
                )?;
            }
        }
        // 0x23efa2b..0x23f011a, in address order of the closed or flipped.
        for user in sweep.progress.users.closed_or_flipped.clone() {
            let size = ex.perp_position(order.asset, &user)?;
            let cancel = match ex.open_orders.perp_stored.get(&(order.asset, user)) {
                Some(orders) => reductions(orders, user, prior.map(|p| p.order.oid), size)?,
                None => continue,
            };
            let rows = ex.unlink_perp_orders(order.asset, order.timestamp, sink, |pass| {
                cancel.iter().try_for_each(|&oid| pass.cancel(&user, oid, 10))
            })?;
            ex.close_perp_orders(
                order.asset,
                rows,
                context.now,
                &mut closings,
                |ex, user| execution.accounts.publish(ex, order.asset, user),
                &mut report,
            )?;
        }
        let PerpClosings {
            removals,
            statuses,
            stored,
        } = closings;
        Ok(PerpExecution {
            stored,
            before_disposition,
            reduce_changes,
            entry,
            sweep,
            removals,
            disposition,
            statuses,
        })
    }
}
