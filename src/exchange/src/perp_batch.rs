//! End-to-end perpetual order batch handler (`0x5561980`) and recursive
//! linked-order cancellation (`0x58e0280`) on Linux x86-64 node #115.
//!
//! Covers all four perpetual batch groupings dispatched through jump table
//! `0x926b78` in `0x5561980`:
//! - `Grouping::Na` (arm 0) and `Grouping::P(bid)` (arm 3) via `0x5b321f0` ->
//!   `0x5862ea0` -> `0x55f7090` -> `0x5593810` -> `0x559c760` -> `0x58fc770`
//!   (both limit matching and trigger storage), `0x5a22c10`, `0x556c920`, and
//!   `0x5560d60`.
//! - `Grouping::NormalTpsl` (arm 1) with parent-failure short-circuit,
//!   `WaitingForFill` / `WaitingForTrigger` child replies (`parent_rests ^ 3`),
//!   partial child-failure continuation, two-child peer pairing (`0x58e48e0`),
//!   and resting-parent child linking (`0x58edb20`).
//! - `Grouping::PositionTpsl` (arm 2) with `WaitingForTrigger` replies,
//!   failure rollback cancellation of already-placed orders (`0x58e0280`), and
//!   two-order peer pairing (`0x58e48e0`).

use crate::{
    builder_fees::OrderAccounts,
    margin_acceptance::PerpSubmissionError,
    orchestrator::Exchange,
    perp_fill_priority::PerpBatchContext,
    perp_order_ids::PerpInsertion,
    perp_remainder::{PerpDisposition, PerpExecutionContext},
    perp_rest_risk::{RestCancelError, RestOverflow},
    perp_trigger_cleanup::PerpStoredRemoval,
    placement::{Placement, PlacementAsset, PlacementGroup, PlacementRequest},
    placement_gate::PlacementObserver,
    trading::{OrderError, PerpOrder, PreparedType},
    Address,
};
use action_dispatch::{account_preparation::Book, order_batch::Batch};
use action_wire::{
    delay::{DelayConfig, DelayError, OrderWire},
    user::orders::Grouping,
};
use node115_assets::{qtys::OverflowSink, PerpAsset};
use node115_orderbook::{CancelError, OrderRecord, OrderRelations};
use std::collections::BTreeSet;

/// One item in the `0x70`-stride reply vector returned by `0x5561980` on
/// status `0x1a2`.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum PerpOrderReply {
    /// Tag 0 (`0x5a22c10`): order had at least one fill (including partial fill
    /// with a resting remainder).
    Filled {
        total_size: f64,
        average_price: f64,
        oid: u64,
        client_id: Option<[u8; 16]>,
    },
    /// Tag 1 (`0x5a22c10`): resting limit order or stored trigger order without
    /// fills.
    Resting {
        oid: u64,
        client_id: Option<[u8; 16]>,
    },
    /// Tag 2 (`0x5563a22`: `1 ^ 3`): `normalTpsl` child whose parent rests on
    /// the book.
    WaitingForFill,
    /// Tag 3 (`0x5563a22`: `0 ^ 3` or `0x5562510`): `normalTpsl` child whose
    /// parent closed, or any `positionTpsl` order.
    WaitingForTrigger,
}

/// Non-`0x1a2` error item in the `0x5561980` reply vector.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PerpBatchError {
    Order(OrderError),
    /// Status `0x52` from `0x447df40` carrying the failing market's name.
    MarginChange { market: String },
    /// Delay/priority-order-type error from `0x3bf0630` inside `0x59308b0`.
    Delay(DelayError),
}

impl PerpBatchError {
    /// Exact 16-bit node #115 status word at item `+0`.
    pub fn status(&self) -> Option<u16> {
        match self {
            Self::Order(err) => err.status(),
            Self::MarginChange { .. } => Some(0x52),
            Self::Delay(err) => Some(*err as u16),
        }
    }
}

/// Combined output of `0x5561980` for a perpetual order batch.
#[derive(Debug, PartialEq)]
pub struct PerpBatchOutcome {
    pub items: Vec<Result<PerpOrderReply, PerpBatchError>>,
    /// Total priority amount collected across `Na`/`P(bid)` fills and resting
    /// orders (debited via `0x5560d60` only when `Grouping::P(bid)` with
    /// `bid != 0`).
    pub priority_total: u64,
}

/// Result of a recursive cancellation (`0x58e0280`) across resting book orders
/// and stored trigger orders.
#[derive(Debug)]
pub enum CancelledPerpOrder {
    Resting {
        order: OrderRecord,
        cancelled_children: Vec<u64>,
    },
    Stored {
        removal: PerpStoredRemoval,
        cancelled_children: Vec<u64>,
    },
}

impl Exchange {
    /// Pair two TP/SL orders mutually via `peer_oid` (`0x58e48e0`).
    /// Resolves through the resting book index first, then off-book stored
    /// orders, matching node #115's lookup order.
    pub fn pair_perp_tpsl_orders(
        &mut self,
        asset: PerpAsset,
        user: Address,
        first: u64,
        second: u64,
    ) {
        self.set_perp_peer(asset, &user, first, Some(second));
        self.set_perp_peer(asset, &user, second, Some(first));
    }

    /// Attach `children` to a resting or stored `normalTpsl` parent
    /// (`0x58edb20`, `RE-010-node115-tpsl-parent-link`).
    pub fn link_perp_tpsl_children(
        &mut self,
        asset: PerpAsset,
        user: Address,
        parent: u64,
        children: &[u64],
    ) {
        self.append_perp_children(asset, &user, parent, children);
        for &child in children {
            self.set_perp_parent(asset, &user, child, Some(parent));
        }
    }

    pub(super) fn set_perp_peer(
        &mut self,
        asset: PerpAsset,
        user: &Address,
        oid: u64,
        peer: Option<u64>,
    ) {
        if let Some(book) = self.perp_books.get_mut(&asset) {
            if let Some(order) = book.get_order(oid) {
                if &order.user == user {
                    if let Some(row) = book.find_order_mut(user, oid) {
                        row.peer_oid = peer;
                    }
                }
                return;
            }
        }
        if let Some(stored) = self
            .open_orders
            .perp_stored
            .get_mut(&(asset, *user))
            .and_then(|m| m.get_mut(&oid))
        {
            stored.peer_oid = peer;
        }
    }

    pub(super) fn set_perp_parent(
        &mut self,
        asset: PerpAsset,
        user: &Address,
        oid: u64,
        parent: Option<u64>,
    ) {
        if let Some(book) = self.perp_books.get_mut(&asset) {
            if let Some(order) = book.get_order(oid) {
                if &order.user == user {
                    if let Some(row) = book.find_order_mut(user, oid) {
                        row.parent_oid = parent;
                    }
                }
                return;
            }
        }
        if let Some(stored) = self
            .open_orders
            .perp_stored
            .get_mut(&(asset, *user))
            .and_then(|m| m.get_mut(&oid))
        {
            stored.parent_oid = parent;
        }
    }

    fn append_perp_children(
        &mut self,
        asset: PerpAsset,
        user: &Address,
        parent: u64,
        children: &[u64],
    ) {
        if let Some(book) = self.perp_books.get_mut(&asset) {
            if let Some(order) = book.get_order(parent) {
                if &order.user == user {
                    if let Some(row) = book.find_order_mut(user, parent) {
                        for &child in children {
                            if !row.child_oids.contains(&child) {
                                row.child_oids.push(child);
                            }
                        }
                    }
                }
                return;
            }
        }
        if let Some(stored) = self
            .open_orders
            .perp_stored
            .get_mut(&(asset, *user))
            .and_then(|m| m.get_mut(&parent))
        {
            for &child in children {
                if !stored.child_oids.contains(&child) {
                    stored.child_oids.push(child);
                }
            }
        }
    }

    pub(super) fn detach_perp_child(
        &mut self,
        asset: PerpAsset,
        user: &Address,
        parent: u64,
        child: u64,
    ) {
        if let Some(book) = self.perp_books.get_mut(&asset) {
            if let Some(row) = book.find_order_mut(user, parent) {
                row.child_oids.retain(|&id| id != child);
                return;
            }
        }
        if let Some(stored) = self
            .open_orders
            .perp_stored
            .get_mut(&(asset, *user))
            .and_then(|m| m.get_mut(&parent))
        {
            stored.child_oids.retain(|&id| id != child);
        }
    }

    /// Recursive cancellation (`0x58e0280`) across both resting book orders and
    /// stored trigger orders, maintaining `parent_oid`, `peer_oid`, and
    /// `child_oids` invariants. Returns `Ok(None)` when absent or owned by
    /// another user (matching `0x58e055e` code `0`).
    pub fn cancel_perp_order(
        &mut self,
        asset: PerpAsset,
        user: &Address,
        oid: u64,
        sink: &mut impl OverflowSink,
        mut report: impl FnMut(RestOverflow),
    ) -> Result<Option<CancelledPerpOrder>, OrderError> {
        let mut visiting = BTreeSet::new();
        self.cancel_perp_order_inner(asset, user, oid, &mut visiting, sink, &mut report)
    }

    fn cancel_perp_order_inner(
        &mut self,
        asset: PerpAsset,
        user: &Address,
        oid: u64,
        visiting: &mut BTreeSet<u64>,
        sink: &mut impl OverflowSink,
        report: &mut impl FnMut(RestOverflow),
    ) -> Result<Option<CancelledPerpOrder>, OrderError> {
        if !visiting.insert(oid) {
            return Err(OrderError::InvalidLayout);
        }
        let resting_meta = self
            .perp_books
            .get(&asset)
            .and_then(|b| b.get_order(oid))
            .filter(|o| &o.user == user)
            .map(|o| (o.parent_oid, o.peer_oid, o.child_oids.clone()));

        let outcome = if let Some((parent_oid, peer_oid, children)) = resting_meta {
            let mut cancelled_children = Vec::new();
            for child in children {
                if self
                    .cancel_perp_order_inner(asset, user, child, visiting, sink, report)?
                    .is_some()
                {
                    cancelled_children.push(child);
                }
            }
            if let Some(peer) = peer_oid {
                self.set_perp_peer(asset, user, peer, None);
            }
            if let Some(parent) = parent_oid {
                self.detach_perp_child(asset, user, parent, oid);
            }
            match self.cancel_perp_rest(asset, user, oid, sink, &mut *report) {
                Ok(order) => Ok(Some(CancelledPerpOrder::Resting {
                    order,
                    cancelled_children,
                })),
                Err(RestCancelError::Book(CancelError::NotFound | CancelError::WrongOwner)) => {
                    Ok(None)
                }
                Err(RestCancelError::AfterUnlink(err)) => Err(err),
                Err(RestCancelError::Book(_)) => Err(OrderError::InvalidLayout),
            }
        } else {
            let stored_meta = self
                .perp_stored_order(asset, user, oid)
                .map(|s| (s.parent_oid, s.peer_oid, s.child_oids.clone()));
            if let Some((parent_oid, peer_oid, children)) = stored_meta {
                let mut cancelled_children = Vec::new();
                for child in children {
                    if self
                        .cancel_perp_order_inner(asset, user, child, visiting, sink, report)?
                        .is_some()
                    {
                        cancelled_children.push(child);
                    }
                }
                if let Some(peer) = peer_oid {
                    self.set_perp_peer(asset, user, peer, None);
                }
                if let Some(parent) = parent_oid {
                    self.detach_perp_child(asset, user, parent, oid);
                }
                Ok(Some(CancelledPerpOrder::Stored {
                    removal: self.take_perp_stored_for_cancel(asset, user, oid)?,
                    cancelled_children,
                }))
            } else {
                Ok(None)
            }
        };
        visiting.remove(&oid);
        outcome
    }

    /// Remove just this stored row with reason 2. A cancellation has
    /// already descended into its children. A modification must preserve
    /// those children for a possible relink after the placement.
    pub(super) fn take_perp_stored_for_cancel(
        &mut self,
        asset: PerpAsset,
        user: &Address,
        oid: u64,
    ) -> Result<PerpStoredRemoval, OrderError> {
        let key = (asset, *user);
        let removed = {
            let orders = self
                .open_orders
                .perp_stored
                .get_mut(&key)
                .ok_or(OrderError::InvalidLayout)?;
            let row = orders.remove(&oid).ok_or(OrderError::InvalidLayout)?;
            if orders.is_empty() {
                self.open_orders.perp_stored.remove(&key);
            }
            row
        };
        if matches!(
            removed.rule,
            crate::perp_stored_status::PerpTriggerRule::Trailing { .. }
        ) {
            self.open_orders.perp_trailing.release(*user);
        }
        let count = self.open_orders.counts.entry(*user).or_default();
        *count = count.saturating_sub(1);
        if let Some(cloid) = removed.order.cloid {
            if let Some(book) = self.perp_books.get_mut(&asset) {
                book.untrack_cloid(*user, cloid, oid);
            }
        }
        Ok(PerpStoredRemoval { removed, code: 2 })
    }

    fn execute_single_perp_order<B: Book>(
        &mut self,
        request: &PlacementRequest<'_, PerpAsset>,
        context: &mut PerpBatchContext<'_, '_, B>,
        observer: Option<&mut PlacementObserver<'_>>,
        sink: &mut impl OverflowSink,
        report: &mut impl FnMut(RestOverflow),
    ) -> Result<Placement<PerpAsset>, OrderError> {
        self.place_one(request, observer, |ex, req| {
            ex.with_placement_account(
                req,
                context.admission,
                context.handler,
                context.book,
                |ex, gate, book| {
                    if matches!(req.order.order_type, PreparedType::Trigger { .. }) {
                        let oid = ex.store_perp_trigger(
                            req.user,
                            req.order,
                            req.builder,
                            context.pretrade.context.now,
                        )?;
                        return Ok(Placement {
                            oid,
                            client_id: req.order.client_id,
                            fills: vec![],
                            check_resting_priority: false,
                        });
                    }
                    let outcome = ex.execute_perp_limit(
                        req,
                        context.pretrade,
                        PerpExecutionContext {
                            accounts: &mut crate::perp_retry::PerpMakerAccounts {
                                admission: gate,
                                handler: context.handler,
                                book,
                            },
                            mode: context.handler.mode_b9a,
                            maker_builders: context.maker_builders,
                        },
                        sink,
                        &mut *report,
                    )?;
                    match &outcome {
                        PerpInsertion::Ready(execution) => {
                            for (fill, settled) in &execution.sweep.fills {
                                ex.credit_perp_fill(gate.accounts, fill, settled, sink)?;
                            }
                            for removal in &execution.removals {
                                context.maker_builders.remove(&removal.order.oid);
                            }
                            for removal in &execution.stored_removals {
                                context.maker_builders.remove(&removal.removed.order.oid);
                            }
                            if let (PerpDisposition::Resting(_), Some(builder)) =
                                (&execution.disposition, req.builder)
                            {
                                context
                                    .maker_builders
                                    .insert(execution.entry.pending.oid, builder.clone());
                            }
                            execution.placement(ex)
                        }
                        PerpInsertion::Rejected { error, .. } => Err(*error),
                    }
                },
            )
        })
    }

    fn summarize_perp_reply(
        &self,
        order: &PerpOrder,
        placed: &Placement<PerpAsset>,
    ) -> Result<PerpOrderReply, OrderError> {
        Ok(match order.asset.summarize(self, &placed.fills)? {
            Some(fill) => PerpOrderReply::Filled {
                total_size: fill.total_size,
                average_price: fill.average_price,
                oid: placed.oid,
                client_id: placed.client_id,
            },
            None => PerpOrderReply::Resting {
                oid: placed.oid,
                client_id: placed.client_id,
            },
        })
    }

    /// Execute a full node #115 perpetual order batch (`0x5561980`) across
    /// `Na`, `P(bid)`, `NormalTpsl`, and `PositionTpsl`.
    ///
    /// Node #115 protocol rejections (empty batch `0x6e`, delay errors
    /// `0xb6`/`0xb7`/`0xb9`/`0xba`, prep errors, margin-table errors `0x52`,
    /// per-order risk/book errors `0xc8`) are returned inside
    /// `Ok(PerpBatchOutcome { items, .. })` just as `0x5561980` returns a
    /// `Vec` of `0x70`-byte response items. `Err(OrderError)` is reserved for
    /// missing local snapshot state / internal invariants.
    #[allow(clippy::too_many_arguments)]
    pub fn execute_perp_order_batch<B: Book>(
        &mut self,
        batch: &Batch,
        delay: Option<&DelayConfig>,
        accounts: &OrderAccounts<'_>,
        mut context: PerpBatchContext<'_, '_, B>,
        mut observer: Option<&mut PlacementObserver<'_>>,
        sink: &mut impl OverflowSink,
        mut report: impl FnMut(RestOverflow),
    ) -> Result<PerpBatchOutcome, OrderError> {
        let single_err = |err: PerpBatchError| {
            Ok(PerpBatchOutcome {
                items: vec![Err(err)],
                priority_total: 0,
            })
        };

        // 0x556199b -> 0x5561d23: empty batch returns single 0x6e item.
        if batch.rows.is_empty() {
            return single_err(PerpBatchError::Order(OrderError::Status(0x6e)));
        }

        // 0x5930947 -> 0x3bf0630: priority delay & order-type check precedes
        // per-row conversion.
        if let Some(cfg) = delay {
            let wires: Vec<OrderWire> = batch.rows.iter().copied().map(OrderWire).collect();
            let priority = match batch.grouping {
                Grouping::P(bid) => bid,
                _ => 0,
            };
            if let Err(err) = cfg.order_seconds(&wires, priority) {
                return single_err(PerpBatchError::Delay(err));
            }
        }

        // 0x5561a51 -> 0x59308b0: row prep, builder, priority balance, group admission.
        let rows = match self.validate_perp_orders(
            batch,
            context.pretrade.context,
            accounts,
            context.admission.accounts,
        ) {
            Ok(rows) => rows,
            Err(err) if err.status().is_some() => return single_err(PerpBatchError::Order(err)),
            Err(err) => return Err(err),
        };

        let user = context.pretrade.context.user;

        // 0x5561b0d..0x5561bcf -> 0x447df40: margin table acceptance.
        match self.accept_perp_margin_tables(user, &rows) {
            Ok(()) => {}
            Err(PerpSubmissionError::MarginChange { market }) => {
                return single_err(PerpBatchError::MarginChange { market });
            }
            Err(PerpSubmissionError::Preparation(err)) => {
                return single_err(PerpBatchError::Order(err));
            }
            Err(PerpSubmissionError::InvalidState) => return Err(OrderError::InvalidLayout),
        }

        // 0x55620cd..0x55620e4: jump table 0x926b78 on grouping.
        match batch.grouping {
            Grouping::Na | Grouping::P(_) => {
                let bid = match batch.grouping {
                    Grouping::P(bid) => bid,
                    _ => 0,
                };
                let group = PlacementGroup {
                    user,
                    rows: &rows,
                    builder: batch.builder.as_ref(),
                    bid,
                };
                let placed_batch = self.collect_book_placements(group, |ex, req| {
                    ex.execute_single_perp_order(
                        req,
                        &mut context,
                        observer.as_deref_mut(),
                        sink,
                        &mut report,
                    )
                })?;
                let items = placed_batch
                    .replies
                    .into_iter()
                    .map(|res| match res {
                        Ok(reply) => Ok(Ok(match reply.fill {
                            Some(fill) => PerpOrderReply::Filled {
                                total_size: fill.total_size,
                                average_price: fill.average_price,
                                oid: reply.oid,
                                client_id: reply.client_id,
                            },
                            None => PerpOrderReply::Resting {
                                oid: reply.oid,
                                client_id: reply.client_id,
                            },
                        })),
                        Err(err) if err.status().is_some() => Ok(Err(PerpBatchError::Order(err))),
                        Err(err) => Err(err),
                    })
                    .collect::<Result<Vec<_>, OrderError>>()?;
                if bid != 0 {
                    self.debit_priority(
                        user,
                        placed_batch.priority_total,
                        false,
                        accounts,
                        context.admission.accounts,
                    )?;
                }
                Ok(PerpBatchOutcome {
                    items,
                    priority_total: placed_batch.priority_total,
                })
            }
            Grouping::NormalTpsl => {
                let Some((parent_row, child_rows)) = rows.split_first() else {
                    return single_err(PerpBatchError::Order(OrderError::Status(0x6e)));
                };
                let parent_req = PlacementRequest {
                    index: 0,
                    user,
                    order: parent_row,
                    builder: batch.builder.as_ref(),
                    bid: 0,
                };
                let parent_placed = match self.execute_single_perp_order(
                    &parent_req,
                    &mut context,
                    observer.as_deref_mut(),
                    sink,
                    &mut report,
                ) {
                    Ok(placed) => placed,
                    Err(err) if err.status().is_some() => {
                        return single_err(PerpBatchError::Order(err));
                    }
                    Err(err) => return Err(err),
                };
                let parent_reply = self.summarize_perp_reply(parent_row, &parent_placed)?;
                let parent_rests = parent_placed.check_resting_priority;
                let parent_oid = parent_placed.oid;
                let mut items = Vec::with_capacity(rows.len());
                items.push(Ok(parent_reply));

                let mut placed_children: Vec<u64> = Vec::with_capacity(child_rows.len());
                for (offset, child_row) in child_rows.iter().enumerate() {
                    let req = PlacementRequest {
                        index: offset + 1,
                        user,
                        order: child_row,
                        builder: batch.builder.as_ref(),
                        bid: 0,
                    };
                    match self.execute_single_perp_order(
                        &req,
                        &mut context,
                        observer.as_deref_mut(),
                        sink,
                        &mut report,
                    ) {
                        Ok(placed) => {
                            placed_children.push(placed.oid);
                            // 0x5563a22: `parent_rests ^ 3` -> 2 (WaitingForFill)
                            // when parent rests, 3 (WaitingForTrigger) when closed.
                            items.push(Ok(if parent_rests {
                                PerpOrderReply::WaitingForFill
                            } else {
                                PerpOrderReply::WaitingForTrigger
                            }));
                        }
                        Err(err) if err.status().is_some() => {
                            items.push(Err(PerpBatchError::Order(err)));
                        }
                        Err(err) => return Err(err),
                    }
                }
                if placed_children.len() == 2 {
                    self.pair_perp_tpsl_orders(
                        parent_row.asset,
                        user,
                        placed_children[0],
                        placed_children[1],
                    );
                }
                if parent_rests && !placed_children.is_empty() {
                    self.link_perp_tpsl_children(
                        parent_row.asset,
                        user,
                        parent_oid,
                        &placed_children,
                    );
                }
                Ok(PerpBatchOutcome {
                    items,
                    priority_total: 0,
                })
            }
            Grouping::PositionTpsl => {
                if rows.is_empty() {
                    return single_err(PerpBatchError::Order(OrderError::Status(0x6e)));
                }
                let mut items = Vec::with_capacity(rows.len());
                let mut placed_orders: Vec<(PerpAsset, u64)> = Vec::with_capacity(rows.len());
                for (index, row) in rows.iter().enumerate() {
                    let req = PlacementRequest {
                        index,
                        user,
                        order: row,
                        builder: batch.builder.as_ref(),
                        bid: 0,
                    };
                    match self.execute_single_perp_order(
                        &req,
                        &mut context,
                        observer.as_deref_mut(),
                        sink,
                        &mut report,
                    ) {
                        Ok(placed) => {
                            placed_orders.push((row.asset, placed.oid));
                            items.push(Ok(PerpOrderReply::WaitingForTrigger));
                        }
                        Err(err) if err.status().is_some() => {
                            // 0x5562758 -> rollback: cancel every order placed
                            // so far in this positionTpsl group and return only
                            // the failing error item.
                            for (asset, oid) in placed_orders {
                                self.cancel_perp_order(asset, &user, oid, sink, &mut report)?;
                            }
                            return single_err(PerpBatchError::Order(err));
                        }
                        Err(err) => return Err(err),
                    }
                }
                if placed_orders.len() == 2 {
                    self.pair_perp_tpsl_orders(
                        placed_orders[0].0,
                        user,
                        placed_orders[0].1,
                        placed_orders[1].1,
                    );
                }
                Ok(PerpBatchOutcome {
                    items,
                    priority_total: 0,
                })
            }
        }
    }
}
