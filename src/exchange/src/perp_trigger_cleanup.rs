//! Per-owner order map after a close or flip, Linux #115 at 0x23efa2b.
//! RE-010-node115-exchange-perp-trigger-cleanup.
use crate::{perp_match_entry::OpenOrderState, trading::OrderError, Address};
use node115_assets::{PerpAsset, Side};
use node115_orderbook::{Book, InsertOrderRequest};
use std::collections::{BTreeMap, BTreeSet};
use OrderError::InvalidLayout;

/// An entry in the secondary map at user +0x20. The trigger variant
/// has an extra word before the shared fields at 0x23eff47.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PerpStoredOrder {
    pub order: InsertOrderRequest,
    pub rule: crate::perp_stored_status::PerpTriggerRule,
    pub parent_oid: Option<u64>,
    pub peer_oid: Option<u64>,
    pub child_oids: Vec<u64>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PerpStoredRemoval {
    pub removed: PerpStoredOrder,
    pub code: u8,
}

pub type PerpUserOrders = BTreeMap<u64, PerpStoredOrder>;

impl OpenOrderState {
    /// 0x23efa2b..0x23f011a. Walk the sign-change set in address order.
    /// A preset ID is protected from direct cancellation, even when flat.
    /// The execution (perp_remainder.rs) selects the same orders and cancels
    /// them with their resting children too.
    pub fn reconcile_stored_orders(
        &mut self,
        asset: PerpAsset,
        users: &BTreeSet<Address>,
        preset: Option<u64>,
        mut book: Option<&mut Book>,
        position: impl Fn(Address) -> i64,
    ) -> Result<Vec<PerpStoredRemoval>, OrderError> {
        let mut removed = Vec::new();
        for &user in users {
            let key = (asset, user);
            let Some(orders) = self.perp_stored.get_mut(&key) else {
                continue;
            };
            let cancel = reductions(orders, user, preset, position(user))?;
            // The caller collects all IDs before invalidating map iterators.
            let first = removed.len();
            for oid in cancel {
                cancel_stored(
                    orders,
                    oid,
                    10,
                    &mut removed,
                    self.counts.entry(user).or_default(),
                )?;
            }
            // A cancelled stored order leaves the client-ID tracker too,
            // as on the other stored-removal path (RemovalPass): the entry
            // goes only if it still names the removed order, so a newer
            // order that took over a repeated client ID keeps its entry.
            if let Some(book) = book.as_deref_mut() {
                for row in &removed[first..] {
                    if let Some(cloid) = row.removed.order.cloid {
                        book.untrack_cloid(
                            row.removed.order.user,
                            cloid,
                            row.removed.order.oid,
                        );
                    }
                }
            }
            // A cancelled trailing order leaves the trailing counts too
            // (RE-006-i3915-trailing-activation, `random_1`).
            for row in &removed[first..] {
                if matches!(row.removed.rule, crate::perp_stored_status::PerpTriggerRule::Trailing { .. }) {
                    self.perp_trailing.release(user);
                }
            }
            if orders.is_empty() {
                self.perp_stored.remove(&key);
            }
        }
        Ok(removed)
    }
}

/// The stored orders of `user` that a position of `size` leaves nothing to
/// reduce. An order with a parent waits for its parent instead.
pub(crate) fn reductions(
    orders: &PerpUserOrders,
    user: Address,
    preset: Option<u64>,
    size: i64,
) -> Result<Vec<u64>, OrderError> {
    let mut cancel = Vec::new();
    for (&oid, row) in orders {
        if row.order.user != user || row.order.oid != oid {
            return Err(InvalidLayout);
        }
        if row.order.reduce_only
            && Some(oid) != preset
            && row.parent_oid.is_none()
            && (size == 0 || (size > 0) != (row.order.side == Side::Ask))
        {
            cancel.push(oid);
        }
    }
    Ok(cancel)
}

fn cancel_stored(
    orders: &mut PerpUserOrders,
    oid: u64,
    code: u8,
    removed: &mut Vec<PerpStoredRemoval>,
    count: &mut u64,
) -> Result<(), OrderError> {
    // Recursive call 0x23cdee2 takes a copy of the child list. Removing a
    // child compacts the parent's live list before the parent is described.
    let mut stack = vec![(oid, false)];
    let mut path = BTreeSet::new();
    while let Some((id, visited)) = stack.pop() {
        if !visited {
            let Some(row) = orders.get(&id) else { continue };
            if !path.insert(id) {
                return Err(InvalidLayout);
            }
            stack.push((id, true));
            stack.extend(row.child_oids.iter().rev().map(|&child| (child, false)));
            continue;
        }
        path.remove(&id);
        let mut row = orders.remove(&id).ok_or(InvalidLayout)?;
        if let Some(peer) = row.peer_oid.take().and_then(|k| orders.get_mut(&k)) {
            peer.peer_oid = None;
        }
        if let Some(parent) = row.parent_oid.take().and_then(|k| orders.get_mut(&k)) {
            parent.child_oids.retain(|&child| child != id);
        }
        *count = count.saturating_sub(1);
        removed.push(PerpStoredRemoval { removed: row, code });
    }
    Ok(())
}
