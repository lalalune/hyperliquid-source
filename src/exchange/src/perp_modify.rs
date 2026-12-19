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
//! a limit order and a trigger order only a trigger order; with `always`
//! either replaces either. A trigger order is kept, not placed in the book.
use crate::{
    orchestrator::Exchange,
    perp_order_ids::PerpInsertion,
    perp_pretrade::PerpPretrade,
    perp_remainder::{PerpExecution, PerpExecutionContext},
    perp_rest_risk::{RestCancelError, RestOverflow},
    perp_retry::MatchAccounts,
    perp_stored_status::PerpTriggerRule,
    perp_trigger_cleanup::PerpStoredRemoval,
    placement::PlacementRequest,
    trading::{OrderError, PerpOrder, PreparedType},
    Address,
};
use node115_assets::{OverflowSink, PerpAsset};
use node115_orderbook::OrderRecord;

/// No resting order of the user has this ID (or client ID) in the book of
/// the new order's market.
pub const MODIFY_NOT_FOUND: u16 = 0x3b;
/// The old order differs in side or reduce-only, or (without `always`) the
/// new order is neither an ALO or GTC limit order replacing a limit order nor
/// a trigger order replacing a trigger order.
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
    /// Linked orders, builder fees and trailing orders are not reconstructed.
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

impl Exchange {
    /// The old order that a modification replaces, and the time in force of
    /// the new order (`0x58f9900`). `Ok(None)`: no old order, and `always`
    /// places the new one without a removal.
    pub fn perp_modify_target(
        &self,
        user: &Address,
        target: ModifyTarget,
        order: &mut PerpOrder,
        always: bool,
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
        let (old, linked, builder, side, reduce_only) = match (resting, stored) {
            (Some(o), _) => (
                ModifyOld::Resting(o.oid),
                o.parent_oid.is_some() || o.peer_oid.is_some() || !o.child_oids.is_empty(),
                o.builder.is_some(),
                o.side,
                o.reduce_only,
            ),
            (None, Some(s)) => {
                if matches!(s.rule, PerpTriggerRule::Trailing { .. }) {
                    return Err(PerpModifyError::Unsupported(
                        "modifying a trailing order is not implemented",
                    ));
                }
                (
                    ModifyOld::Stored(s.order.oid),
                    s.parent_oid.is_some() || s.peer_oid.is_some() || !s.child_oids.is_empty(),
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
        if linked {
            return Err(PerpModifyError::Unsupported(
                "modifying a linked order is not implemented",
            ));
        }
        if builder {
            return Err(PerpModifyError::Unsupported(
                "builder fees on orders are not implemented",
            ));
        }
        if side != order.side || reduce_only != order.reduce_only {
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
        mut report: impl FnMut(RestOverflow),
    ) -> Result<PerpModified, PerpModifyError> {
        let user = inputs.context.user;
        let mut order = self
            .prepare_perp_order(row, inputs.context)
            .map_err(PerpModifyError::Order)?;
        let old = self.perp_modify_target(&user, target, &mut order, always)?;
        let asset: PerpAsset = order.asset;
        let removed = match old {
            Some(ModifyOld::Resting(oid)) => Some(ModifyRemoved::Resting(
                self.cancel_perp_rest(asset, &user, oid, sink, &mut report)
                    .map_err(PerpModifyError::Cancel)?,
            )),
            Some(ModifyOld::Stored(oid)) => Some(ModifyRemoved::Stored(
                self.remove_perp_stored(asset, &user, oid, 2)
                    .map_err(PerpModifyError::Placement)?
                    .expect("found by the lookup"),
            )),
            None => None,
        };
        let error = if matches!(order.order_type, PreparedType::Trigger { .. }) {
            match self.store_perp_trigger(user, &order, inputs.context.now) {
                Ok(oid) => {
                    return Ok(PerpModified {
                        removed,
                        placed: ModifyPlaced::Stored(oid),
                    })
                }
                Err(error) => error,
            }
        } else {
            let request = PlacementRequest {
                index: 0,
                user,
                order: &order,
                builder: None,
                bid: 0,
            };
            match self.execute_perp_limit(&request, inputs, execution, sink, report) {
                Ok(PerpInsertion::Ready(execution)) => {
                    return Ok(PerpModified {
                        removed,
                        placed: ModifyPlaced::Resting(execution),
                    })
                }
                Ok(PerpInsertion::Rejected { error, .. }) | Err(error) => error,
            }
        };
        Err(if error.status() == Some(MARKET) {
            PerpModifyError::NotPlaced(error)
        } else {
            PerpModifyError::Placement(error)
        })
    }
}
