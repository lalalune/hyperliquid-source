//! Replace a resting or stored perpetual order (`modify` of node #115,
//! `0x555d440` and its twin `0x555f0d0`, perpetual arm).
//!
//! Observed by running `0x555d440` whole in `tools/x86_115.py`
//! (RE-006-i3915-modify-whole-call): the new order is converted first
//! (`0x517a670`), then the old one is looked up in the book of the new order's
//! market (`0x58f9900`), removed with reason 2 (`0x58e2a80`), and the new order
//! is placed through `0x5593810` -> `0x559c760` -> `0x58fc770`. A failed
//! placement leaves the old order removed.
//!
//! Trigger orders (RE-006-i3915-trigger-modify): the lookup also finds the
//! user's stored trigger orders. Without `always` a limit order replaces only
//! a limit order and a trigger order only a trigger order. Even with
//! `always`, a child with a parent cannot become a limit order.
//!
//! RE-010-i3919-pair23-A-exchange: removing the old row detaches live
//! links before matching. The placement outcome determines which links
//! the replacement inherits and which children must be cancelled.
use crate::{
    orchestrator::Exchange,
    perp_batch::CancelledPerpOrder,
    perp_fill_size::fill_builder,
    perp_order_ids::PerpInsertion,
    perp_pretrade::PerpPretrade,
    perp_remainder::{PerpDisposition, PerpExecution, PerpExecutionContext},
    perp_rest_risk::{RestCancelError, RestOverflow},
    perp_retry::MatchAccounts,
    perp_stored_status::PerpTriggerRule,
    perp_trigger_cleanup::PerpStoredRemoval,
    placement::PlacementRequest,
    trading::{OrderError, PerpOrder, PreparedType},
    Address,
};
use node115_assets::{OverflowSink, PerpAsset};
use node115_orderbook::{
    level_change_record::{Record, Route},
    OrderRecord,
};

/// No resting order of the user has this ID (or client ID) in the book of
/// the new order's market.
pub const MODIFY_NOT_FOUND: u16 = 0x3b;
/// The side or reduce-only flag differs, a child would become a limit
/// order, or the order kind or time in force is disallowed without `always`.
pub const MODIFY_NOT_ALLOWED: u16 = 0x3c;
/// The placement returned `0xc8`; the old order stays removed.
pub const MODIFY_NOT_PLACED: u16 = 0x3d;

const ALO: u8 = 0;
const GTC: u8 = 2;
/// Status word of a rejected placement (`0x58fc770`).
const MARKET: u16 = 0xc8;

/// The 24-byte key lane: byte 0 selects the client ID (bytes 1..17) or the
/// order ID (word at +8).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ModifyTarget {
    Oid(u64),
    Client([u8; 16]),
}

#[derive(Clone, Debug, PartialEq)]
pub enum PerpModifyError {
    /// Raised before the lookup: the conversion of the new order failed.
    Order(OrderError),
    NotFound,
    NotAllowed,
    /// The old order was removed, then the placement failed with `0xc8`.
    /// The payload is the placement's error.
    NotPlaced(OrderError),
    /// The placement failed with another status after the removal.
    Placement(OrderError),
    /// The removal of a found order failed. Not reached by #115 state.
    Cancel(RestCancelError),
    /// Unsupported by the caller or outside the reconstructed order types.
    Unsupported(&'static str),
}

impl PerpModifyError {
    /// The status word of the 0x70-byte result.
    pub fn status(&self) -> Option<u16> {
        match self {
            Self::Order(e) | Self::Placement(e) => e.status(),
            Self::NotFound => Some(MODIFY_NOT_FOUND),
            Self::NotAllowed => Some(MODIFY_NOT_ALLOWED),
            Self::NotPlaced(_) => Some(MODIFY_NOT_PLACED),
            Self::Cancel(_) | Self::Unsupported(_) => None,
        }
    }
}

/// The order a modification replaces.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ModifyOld {
    /// A limit order resting in the book.
    Resting(u64),
    /// A stored (untriggered) trigger order of the user.
    Stored(u64),
}

impl ModifyOld {
    pub fn oid(self) -> u64 {
        match self {
            Self::Resting(oid) | Self::Stored(oid) => oid,
        }
    }
}

#[derive(Debug)]
pub enum ModifyRemoved {
    Resting(OrderRecord),
    Stored(PerpStoredRemoval),
}

/// Selected fields from the two removal journals consumed at 0x555dd26
/// and 0x555e226. A stored order has only a status. A resting order also
/// has a preceding level change. Placement events are a separate stream.
#[derive(Debug)]
pub enum ModifyRemovalEvent {
    Level(Record),
    Status { oid: u64, code: u8 },
}

impl ModifyRemoved {
    fn report(&self, asset: PerpAsset, observe: &mut impl FnMut(ModifyRemovalEvent)) {
        let (oid, code) = match self {
            Self::Resting(row) => {
                let level = crate::perp_removal::removal_record(Route::Perpetual, asset.0, row);
                observe(ModifyRemovalEvent::Level(level));
                (row.oid, 2)
            }
            Self::Stored(row) => (row.removed.order.oid, row.code),
        };
        observe(ModifyRemovalEvent::Status { oid, code });
    }
}

#[derive(Debug)]
pub enum ModifyPlaced {
    /// A limit order, executed against the book.
    Resting(PerpExecution),
    /// A trigger order, stored under this order ID.
    Stored(u64),
}

#[derive(Debug)]
pub struct PerpModified {
    /// The removed order. `None` when `always` placed without one.
    pub removed: Option<ModifyRemoved>,
    pub placed: ModifyPlaced,
}

/// The links of a removed order, which its replacement takes over.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ModifyLinks {
    pub parent: Option<u64>,
    pub peer: Option<u64>,
    pub children: Vec<u64>,
}

impl Exchange {
    /// The old order that a modification replaces, and the time in force of
    /// the new order (`0x58f9900`). `Ok(None)`: no old order, and `always`
    /// places the new one without a removal. This lookup alone is used by
    /// the node ledger, which cannot keep the builder of an order.
    pub fn perp_modify_target(
        &self,
        user: &Address,
        target: ModifyTarget,
        order: &mut PerpOrder,
        always: bool,
    ) -> Result<Option<ModifyOld>, PerpModifyError> {
        self.lookup_perp_modify(user, target, order, always, false)
    }

    fn lookup_perp_modify(
        &self,
        user: &Address,
        target: ModifyTarget,
        order: &mut PerpOrder,
        always: bool,
        handle_builder: bool,
    ) -> Result<Option<ModifyOld>, PerpModifyError> {
        let book = self.perp_books.get(&order.asset);
        // An order ID, or the order the book's client-ID tracker names; the
        // tracker also holds stored orders. The book is searched first, then
        // the user's stored orders.
        let oid = match target {
            ModifyTarget::Oid(oid) => Some(oid),
            ModifyTarget::Client(cloid) => book.and_then(|book| book.cloid_oid(user, cloid)),
        };
        let resting = oid.and_then(|oid| book?.get_order(oid).filter(|o| o.user == *user));
        let stored = oid.and_then(|oid| self.perp_stored_order(order.asset, user, oid));
        let (old, parent, builder, side, reduce_only) = match (resting, stored) {
            (Some(o), _) => (
                ModifyOld::Resting(o.oid),
                o.parent_oid,
                o.builder.is_some(),
                o.side,
                o.reduce_only,
            ),
            (None, Some(s)) => {
                // 0x58f9baf: a stored order that is not a fixed trigger is
                // refused before every other check, also with `always`
                // (RE-006-i3915-trailing-modify).
                if matches!(s.rule, PerpTriggerRule::Trailing { .. }) {
                    return Err(PerpModifyError::NotAllowed);
                }
                (
                    ModifyOld::Stored(s.order.oid),
                    s.parent_oid,
                    s.order.builder.is_some(),
                    s.order.side,
                    s.order.reduce_only,
                )
            }
            (None, None) => {
                return if always {
                    Ok(None)
                } else {
                    Err(PerpModifyError::NotFound)
                };
            }
        };
        if !handle_builder && builder {
            return Err(PerpModifyError::Unsupported(
                "builder fees on orders are not implemented",
            ));
        }
        if side != order.side || reduce_only != order.reduce_only {
            return Err(PerpModifyError::NotAllowed);
        }
        // 0x58f9efd..0x58f9f0e precedes the `always` test at 0x58f9f31.
        if parent.is_some() && matches!(order.order_type, PreparedType::Limit(_)) {
            return Err(PerpModifyError::NotAllowed);
        }
        if !always {
            // ALO stays ALO and GTC becomes ALO; IOC and both market kinds
            // are refused. A trigger order replaces only a trigger order.
            order.order_type = match (old, order.order_type) {
                (ModifyOld::Resting(_), PreparedType::Limit(ALO | GTC)) => PreparedType::Limit(ALO),
                (ModifyOld::Stored(_), trigger @ PreparedType::Trigger { .. }) => trigger,
                _ => return Err(PerpModifyError::NotAllowed),
            };
        }
        Ok(Some(old))
    }

    /// `modify` of one perpetual order: convert the 56-byte row, find and
    /// check the old order, remove it, then place the new limit order with a
    /// priority bid of 0 or store the new trigger order.
    pub fn modify_perp_limit(
        &mut self,
        target: ModifyTarget,
        row: &[u8; 56],
        always: bool,
        inputs: PerpPretrade<'_>,
        execution: PerpExecutionContext<'_, impl MatchAccounts>,
        sink: &mut impl OverflowSink,
        report: impl FnMut(RestOverflow),
    ) -> Result<PerpModified, PerpModifyError> {
        self.modify_perp_limit_with_removals(
            target,
            row,
            always,
            inputs,
            execution,
            sink,
            report,
            |_| {},
        )
    }

    /// As `modify_perp_limit`, also reporting removal events for the old
    /// order and direct TP/SL children, including on a rejected placement.
    #[allow(clippy::too_many_arguments)]
    pub fn modify_perp_limit_with_removals(
        &mut self,
        target: ModifyTarget,
        row: &[u8; 56],
        always: bool,
        inputs: PerpPretrade<'_>,
        execution: PerpExecutionContext<'_, impl MatchAccounts>,
        sink: &mut impl OverflowSink,
        mut report: impl FnMut(RestOverflow),
        mut observe: impl FnMut(ModifyRemovalEvent),
    ) -> Result<PerpModified, PerpModifyError> {
        let user = inputs.context.user;
        let mut order = self
            .prepare_perp_order(row, inputs.context)
            .map_err(PerpModifyError::Order)?;
        let old = self.lookup_perp_modify(&user, target, &mut order, always, true)?;
        let asset: PerpAsset = order.asset;
        let removed = match old {
            Some(ModifyOld::Resting(oid)) => Some(ModifyRemoved::Resting(
                self.cancel_perp_rest(asset, &user, oid, sink, &mut report)
                    .map_err(PerpModifyError::Cancel)?,
            )),
            Some(ModifyOld::Stored(oid)) => Some(ModifyRemoved::Stored(
                self.take_perp_stored_for_cancel(asset, &user, oid)
                    .map_err(PerpModifyError::Placement)?,
            )),
            None => None,
        };
        // 0x555dd3c..0x555ddea: the replacement carries a copy of the old
        // order's builder (Core +0x58, clone 0x5b45a00). Without an old order
        // it has none (RE-006-i3915-builder-orders).
        let builder = match &removed {
            Some(ModifyRemoved::Resting(o)) => o.builder.as_ref(),
            Some(ModifyRemoved::Stored(removal)) => removal.removed.order.builder.as_ref(),
            None => None,
        }
        .map(fill_builder);
        let links = match &removed {
            Some(row) => self.detach_modified_perp(asset, &user, row),
            None => ModifyLinks::default(),
        };

        if let Some(row) = &removed {
            row.report(asset, &mut observe);
        }
        let result = if matches!(order.order_type, PreparedType::Trigger { .. }) {
            self.store_perp_trigger(user, &order, builder.as_ref(), inputs.context.now)
                .map(ModifyPlaced::Stored)
        } else {
            let request = PlacementRequest {
                index: 0,
                user,
                order: &order,
                builder: builder.as_ref(),
                bid: 0,
            };
            match self.execute_perp_limit(&request, inputs, execution, sink, &mut report) {
                Ok(PerpInsertion::Ready(execution)) => Ok(ModifyPlaced::Resting(execution)),
                Ok(PerpInsertion::Rejected { error, .. }) | Err(error) => Err(error),
            }
        };
        let placed = match result {
            Ok(placed) => placed,
            Err(error) => {
                // 0x555e1f0 -> 0x58ed7a0 cancels children in saved order
                // on a protocol failure. An internal error has no such reply.
                if error.status().is_some() {
                    for &child in &links.children {
                        let cancelled = self
                            .cancel_perp_order(asset, &user, child, sink, &mut report)
                            .map_err(PerpModifyError::Placement)?;
                        match cancelled {
                            Some(CancelledPerpOrder::Resting { order, .. }) => {
                                ModifyRemoved::Resting(order).report(asset, &mut observe)
                            }
                            Some(CancelledPerpOrder::Stored { removal, .. }) => {
                                ModifyRemoved::Stored(removal).report(asset, &mut observe)
                            }
                            None => {}
                        }
                    }
                }
                return Err(if error.status() == Some(MARKET) {
                    PerpModifyError::NotPlaced(error)
                } else {
                    PerpModifyError::Placement(error)
                });
            }
        };

        // 0x555e076 tests whether a live order remains. A partially filled
        // order can still own its children. A fully filled one cannot.
        let replacement = match &placed {
            ModifyPlaced::Stored(oid) => Some(*oid),
            ModifyPlaced::Resting(exec) => matches!(exec.disposition, PerpDisposition::Resting(_))
                .then_some(exec.entry.pending.oid),
        };
        if let Some(oid) = replacement {
            self.relink_modified_perp(asset, user, &links, oid);
        }
        Ok(PerpModified { removed, placed })
    }

    /// 0x58e2a80 removes only the old row. Keep the saved list and detach its
    /// links before the sweep can close the position and remove the
    /// corresponding triggers.
    pub fn detach_modified_perp(
        &mut self,
        asset: PerpAsset,
        user: &Address,
        removed: &ModifyRemoved,
    ) -> ModifyLinks {
        let (oid, parent, peer, children) = match removed {
            ModifyRemoved::Resting(o) => (o.oid, o.parent_oid, o.peer_oid, &o.child_oids),
            ModifyRemoved::Stored(removal) => {
                let o = &removal.removed;
                (o.order.oid, o.parent_oid, o.peer_oid, &o.child_oids)
            }
        };
        for &child in children {
            self.set_perp_parent(asset, user, child, None);
        }
        if let Some(peer) = peer {
            self.set_perp_peer(asset, user, peer, None);
        }
        if let Some(parent) = parent {
            self.detach_perp_child(asset, user, parent, oid);
        }
        ModifyLinks {
            parent,
            peer,
            children: children.clone(),
        }
    }

    /// 0x58f87f0 filters the old child list after placement, then appends to
    /// the parent, repairs a live peer and links children. `oid` is the live
    /// replacement.
    pub fn relink_modified_perp(
        &mut self,
        asset: PerpAsset,
        user: Address,
        links: &ModifyLinks,
        oid: u64,
    ) {
        let children: Vec<_> = links
            .children
            .iter()
            .copied()
            .filter(|&id| self.perp_link_exists(asset, &user, id))
            .collect();
        if let Some(parent) = links.parent {
            self.link_perp_tpsl_children(asset, user, parent, &[oid]);
        }
        if let Some(peer) = links
            .peer
            .filter(|&id| self.perp_link_exists(asset, &user, id))
        {
            self.pair_perp_tpsl_orders(asset, user, oid, peer);
        }
        if !children.is_empty() {
            self.link_perp_tpsl_children(asset, user, oid, &children);
        }
    }

    fn perp_link_exists(&self, asset: PerpAsset, user: &Address, oid: u64) -> bool {
        self.perp_books
            .get(&asset)
            .and_then(|book| book.get_order(oid))
            .is_some_and(|o| &o.user == user)
            || self.perp_stored_order(asset, user, oid).is_some()
    }
}
