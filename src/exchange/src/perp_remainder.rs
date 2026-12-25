//! Ordinary perpetual placement through the post-sweep remainder.
//! RE-010-node115-exchange-perp-remainder on Linux #115.
use crate::{
    orchestrator::Exchange,
    perp_fill_size::PerpMatchProgress,
    perp_match_entry::PerpMatchEntry,
    perp_order_ids::PerpInsertion,
    perp_pretrade::PerpPretrade,
    perp_removal::PerpRemoval,
    perp_rest_risk::{RestOverflow, TradeLimits},
    perp_status::PerpOrderStatus,
    perp_sweep::{PerpSweep, SweepContext},
    perp_trade_limits::TradeRequest,
    perp_trigger_cleanup::PerpStoredRemoval,
    placement::PlacementRequest,
    placement_accounts::AccountMarket,
    trading::{OrderContext, OrderError},
};
use action_dispatch::accounts::AccountState;
use action_wire::user::orders::Builder;
use node115_assets::{qtys::OverflowSink, PerpAsset, Px, Sz};
use node115_orderbook::{level_change_record::Record, tif_name_codec::Tif};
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
    /// How many of the removals come before the disposition.
    pub swept: usize,
    pub disposition: PerpDisposition,
    /// Size replacements after disposition, in affected-owner order.
    pub reduce_changes: Vec<Record>,
    /// Stored orders that went with a resting one, as its peer or its child.
    /// The record of each comes before that of the removal with this index.
    pub linked_statuses: Vec<(usize, crate::perp_stored_status::PerpStoredStatus)>,
    /// Secondary-map cancellations after the ordinary level changes.
    pub stored_removals: Vec<PerpStoredRemoval>,
    pub stored_statuses: Vec<crate::perp_stored_status::PerpStoredStatus>,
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

    /// Consume the post-sweep flags after maker removal, before secondary
    /// reduce-only reconciliation. The reservation uses the original size.
    pub fn finish_perp_remainder(
        &mut self,
        mut entry: PerpMatchEntry,
        after: PerpRemainder,
        context: &OrderContext,
        capacity: impl FnOnce(&Self, &PerpMatchEntry) -> Result<TradeLimits, OrderError>,
        sink: &mut impl OverflowSink,
        report: impl FnMut(RestOverflow),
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
            let admission = if !self.open_orders.allows_rest(order.user, order.reduce_only) {
                Err(reject(24))
            } else if !self.perp_price_allowed(asset, order.side, entry.price, context)? {
                Err(reject(19))
            } else {
                let limits = capacity(self, &entry)?;
                self.reserve_perp_rest(&entry, context, limits, report)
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

    fn finalize_perp_removals(
        &mut self,
        rows: Vec<(PerpRemoval, Tif, bool)>,
        time: crate::clock::ExchangeTime,
        removals: &mut Vec<PerpRemoval>,
        statuses: &mut Vec<PerpOrderStatus>,
        accounts: &mut impl crate::perp_retry::MatchAccounts,
        mut report: impl FnMut(RestOverflow),
    ) -> Result<(), OrderError> {
        for (removed, tif, unspecified) in rows {
            let mut status = PerpOrderStatus::removed(
                self.perp_order_meta(removed.asset)?,
                &removed,
                tif,
                unspecified,
                time,
            )?;
            // An activated trigger order keeps its description.
            let key = (removed.asset, removed.order.oid);
            if let Some(description) = self.open_orders.perp_triggered.remove(&key) {
                status.description = description;
                // 0x5913430: an order of kind 10 leaving takes one off the
                // trailing counts (RE-006-i3915-trailing-scan, `rest_then_fill`).
                if description == node115_orderbook::OrderDescription::TrailingStopMarket {
                    self.open_orders.perp_trailing.release(removed.order.user);
                }
            }
            statuses.push(status);
            self.release_removed_perp_rest(&removed, true, &mut report)?;
            accounts.publish(self, removed.asset, removed.order.user)?;
            removals.push(removed);
        }
        Ok(())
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
            )
        });
        if let (
            Ok(PerpInsertion::Rejected {
                removals, statuses, ..
            }),
            Some(rows),
        ) = (&mut result, unlinked)
        {
            (*removals, *statuses) = rows;
        }
        result
    }

    /// Match an admitted entry, finalize removed makers, rest or close the
    /// remainder, then reconcile reduce-only and stored orders. `lots` is
    /// the size of the original request (zero for an unspecified size).
    /// When the remainder is refused, the removals already made are left in
    /// `unlinked`.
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
        unlinked: &mut Option<(Vec<PerpRemoval>, Vec<PerpOrderStatus>)>,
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
        let finalized = if order.crosses {
            ex.remove_perp_makers_at(order.asset, &sweep.progress, order.timestamp, sink)?
        } else {
            Default::default()
        };
        let (finalized, linked) = finalized;
        let mut removals = Vec::with_capacity(finalized.len());
        let mut statuses = Vec::new();
        let mut linked_statuses = Vec::new();
        let describe = |ex: &Self, first: usize, linked: Vec<(usize, PerpStoredRemoval)>| {
            linked
                .into_iter()
                .map(|(at, row)| {
                    let meta = ex.perp_order_meta(order.asset)?;
                    Ok((first + at, row.describe(meta, order.asset, context.now)?))
                })
                .collect::<Result<Vec<_>, OrderError>>()
        };
        linked_statuses.extend(describe(ex, 0, linked)?);
        ex.finalize_perp_removals(
            finalized,
            context.now,
            &mut removals,
            &mut statuses,
            &mut *execution.accounts,
            &mut report,
        )?;
        let swept = removals.len();
        let disposition = match ex.finish_perp_remainder(
            entry.clone(),
            (&sweep).into(),
            context,
            |ex, candidate| ex.perp_trade_limits(TradeRequest::resting(candidate)),
            sink,
            &mut report,
        ) {
            Ok(disposition) => disposition,
            Err(error) => {
                *unlinked = Some((removals, statuses));
                return Err(error);
            }
        };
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
            }
            PerpDisposition::Closed { unfilled } => {
                let mut original = entry.pending.as_book_request();
                original.sz = Sz(entry.requested_lots);
                statuses.push(PerpOrderStatus::describe(
                    ex.perp_order_meta(order.asset)?,
                    order.asset,
                    &original,
                    *unfilled,
                    unspecified,
                    context.now,
                    1,
                )?);
            }
        }
        let mut reduce_changes = vec![];
        for &user in &sweep.progress.users.affected {
            let pdi = dex_registry::registry::Pdi(order.asset.pdi().0 as usize);
            let position = ex
                .dex_registry
                .get(pdi)
                .map_err(|_| OrderError::InvalidLayout)?
                .clearinghouse
                .funding
                .accounts
                .get(&user)
                .and_then(|a| a.positions.get(&order.asset.0))
                .map_or(0, |p| p.size);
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
                let (rows, linked) =
                    ex.remove_perp_makers_at(order.asset, &pass, order.timestamp, sink)?;
                linked_statuses.extend(describe(ex, removals.len(), linked)?);
                ex.finalize_perp_removals(
                    rows,
                    context.now,
                    &mut removals,
                    &mut statuses,
                    &mut *execution.accounts,
                    &mut report,
                )?;
            }
        }
        let pdi = dex_registry::registry::Pdi(order.asset.pdi().0 as usize);
        let accounts = &ex
            .dex_registry
            .get(pdi)
            .map_err(|_| OrderError::InvalidLayout)?
            .clearinghouse
            .funding
            .accounts;
        let stored_removals = ex.open_orders.reconcile_stored_orders(
            order.asset,
            &sweep.progress.users.closed_or_flipped,
            None,
            ex.perp_books.get_mut(&order.asset),
            |user| {
                accounts
                    .get(&user)
                    .and_then(|a| a.positions.get(&order.asset.0))
                    .map_or(0, |p| p.size)
            },
        )?;
        let stored_statuses = stored_removals
            .iter()
            .map(|row| {
                row.describe(
                    ex.perp_order_meta(order.asset)?,
                    order.asset,
                    context.now,
                )
            })
            .collect::<Result<_, _>>()?;
        Ok(PerpExecution {
            linked_statuses,
            stored_statuses,
            stored_removals,
            reduce_changes,
            entry,
            sweep,
            removals,
            swept,
            disposition,
            statuses,
        })
    }
}
