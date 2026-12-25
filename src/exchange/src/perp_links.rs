//! Closed orders with their linked children, node #115.
//! RE-006-i3915-linked-orders; the child vector is RE-006-i3915-children.
//!
//! A closing record describes the orders that the closed order's child list
//! (Core +0x30) still names. The lookup takes the owner's stored orders
//! first and then the slab by order ID alone, so a resting order of another
//! user is described too. IDs that name nothing are skipped. The records are
//! made while the orders are unlinked, one after the other: a child can be
//! gone by the time the next record is written.
use crate::{
    clock::ExchangeTime,
    orchestrator::Exchange,
    perp_match_entry::OpenOrderState,
    perp_removal::PerpRemoval,
    perp_rest_risk::RestOverflow,
    perp_status::PerpOrderStatus,
    perp_stored_status::PerpStoredStatus,
    perp_trigger_cleanup::{PerpStoredOrder, PerpStoredRemoval},
    trading::OrderError,
    Address,
};
use node115_assets::{PerpAsset, PerpMeta};
use node115_orderbook::{tif_name_codec::Tif, Book, OrderDescription, OrderRecord};
use OrderError::InvalidLayout;

/// The description of a child inside its parent's record. Its status and
/// event time are those of the enclosing record.
#[derive(Clone, Debug, PartialEq)]
pub enum PerpChildStatus {
    Resting(PerpOrderStatus),
    Stored(PerpStoredStatus),
}

/// A stored order closed during a call, among the resting orders closed.
#[derive(Clone, Debug, PartialEq)]
pub struct PerpStoredClosing {
    /// Number of `statuses` written before this one.
    pub at: usize,
    pub removal: PerpStoredRemoval,
    pub status: PerpStoredStatus,
}

/// What one call closed. `removals` and `statuses` are parallel, except that
/// an execution adds the status of its own order.
#[derive(Debug, Default, PartialEq)]
pub struct PerpClosings {
    pub removals: Vec<PerpRemoval>,
    pub statuses: Vec<PerpOrderStatus>,
    pub stored: Vec<PerpStoredClosing>,
}

/// An order as a record describes it, at the moment of that record.
#[derive(Clone, Debug)]
pub(crate) enum LinkedOrder {
    Resting {
        order: OrderRecord,
        tif: Tif,
        unspecified: bool,
        /// The trigger description that an activated order keeps.
        kept: Option<OrderDescription>,
        children: Vec<LinkedOrder>,
    },
    Stored {
        order: PerpStoredOrder,
        children: Vec<LinkedOrder>,
    },
}

#[derive(Clone, Debug)]
pub(crate) struct ClosedOrder {
    pub order: LinkedOrder,
    pub code: u8,
}

impl LinkedOrder {
    pub fn oid(&self) -> u64 {
        match self {
            Self::Resting { order, .. } => order.oid,
            Self::Stored { order, .. } => order.order.oid,
        }
    }

    fn describe(
        &self,
        meta: &PerpMeta,
        asset: PerpAsset,
        code: u8,
        time: ExchangeTime,
    ) -> Result<PerpChildStatus, OrderError> {
        match self {
            Self::Resting {
                order,
                tif,
                unspecified,
                kept,
                children,
            } => {
                let removal = PerpRemoval {
                    asset,
                    order: order.clone(),
                    code,
                };
                let mut status = PerpOrderStatus::removed(meta, &removal, *tif, *unspecified, time)?;
                if let Some(description) = kept {
                    status.description = *description;
                }
                status.children = describe_children(children, meta, asset, code, time)?;
                Ok(PerpChildStatus::Resting(status))
            }
            Self::Stored { order, children } => {
                let removal = PerpStoredRemoval {
                    removed: order.clone(),
                    code,
                };
                let mut status = removal.describe(meta, asset, time)?;
                status.children = describe_children(children, meta, asset, code, time)?;
                Ok(PerpChildStatus::Stored(status))
            }
        }
    }
}

pub(crate) fn describe_children(
    children: &[LinkedOrder],
    meta: &PerpMeta,
    asset: PerpAsset,
    code: u8,
    time: ExchangeTime,
) -> Result<Vec<PerpChildStatus>, OrderError> {
    children
        .iter()
        .map(|child| child.describe(meta, asset, code, time))
        .collect()
}

impl OpenOrderState {
    /// The live orders that the child list `ids` of an order of `user` names.
    pub(crate) fn linked_children(
        &self,
        book: &Book,
        asset: PerpAsset,
        user: &Address,
        ids: &[u64],
    ) -> Result<Vec<LinkedOrder>, OrderError> {
        self.children_below(book, asset, user, ids, &mut vec![])
    }

    fn children_below(
        &self,
        book: &Book,
        asset: PerpAsset,
        user: &Address,
        ids: &[u64],
        path: &mut Vec<u64>,
    ) -> Result<Vec<LinkedOrder>, OrderError> {
        let stored = self.perp_stored.get(&(asset, *user));
        let mut out = vec![];
        for &id in ids {
            // The order batch links in one level. A cycle has no description.
            if path.contains(&id) {
                return Err(InvalidLayout);
            }
            path.push(id);
            if let Some(order) = stored.and_then(|orders| orders.get(&id)) {
                out.push(LinkedOrder::Stored {
                    order: order.clone(),
                    children: self.children_below(book, asset, user, &order.child_oids, path)?,
                });
            } else if let Some(order) = book.get_order(id) {
                let (tif, unspecified) = book.order_terms(id).ok_or(InvalidLayout)?;
                out.push(LinkedOrder::Resting {
                    order: order.clone(),
                    tif,
                    unspecified,
                    kept: self.perp_triggered.get(&(asset, id)).copied(),
                    children: self.children_below(book, asset, &order.user, &order.child_oids, path)?,
                });
            }
            path.pop();
        }
        Ok(out)
    }
}

impl Exchange {
    /// Describe unlinked orders and release what the resting ones reserved.
    pub(crate) fn close_perp_orders(
        &mut self,
        asset: PerpAsset,
        rows: Vec<ClosedOrder>,
        time: ExchangeTime,
        out: &mut PerpClosings,
        mut publish: impl FnMut(&Exchange, Address) -> Result<(), OrderError>,
        mut report: impl FnMut(RestOverflow),
    ) -> Result<(), OrderError> {
        for ClosedOrder { order, code } in rows {
            let status = order.describe(self.perp_order_meta(asset)?, asset, code, time)?;
            match (order, status) {
                (LinkedOrder::Resting { order, .. }, PerpChildStatus::Resting(status)) => {
                    out.statuses.push(status);
                    let removal = PerpRemoval { asset, order, code };
                    self.release_removed_perp_rest(&removal, true, &mut report)?;
                    publish(self, removal.order.user)?;
                    out.removals.push(removal);
                }
                (LinkedOrder::Stored { order, .. }, PerpChildStatus::Stored(status)) => {
                    out.stored.push(PerpStoredClosing {
                        at: out.statuses.len(),
                        removal: PerpStoredRemoval {
                            removed: order,
                            code,
                        },
                        status,
                    });
                }
                _ => unreachable!("a description has the kind of its order"),
            }
        }
        Ok(())
    }

    /// The status of the stored order `row` with `code`, and its children.
    pub(crate) fn describe_perp_stored(
        &self,
        asset: PerpAsset,
        row: &PerpStoredOrder,
        code: u8,
        time: ExchangeTime,
    ) -> Result<PerpStoredStatus, OrderError> {
        let meta = self.perp_order_meta(asset)?;
        let book = self.perp_books.get(&asset).ok_or(InvalidLayout)?;
        let children =
            self.open_orders
                .linked_children(book, asset, &row.order.user, &row.child_oids)?;
        let mut status = PerpStoredRemoval {
            removed: row.clone(),
            code,
        }
        .describe(meta, asset, time)?;
        status.children = describe_children(&children, meta, asset, code, time)?;
        Ok(status)
    }
}
