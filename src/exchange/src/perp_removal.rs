//! Deferred maker removal after the ordinary perpetual sweep.
//! Node #115, RE-010-node115-exchange-perp-removal.
use crate::{
    orchestrator::Exchange,
    perp_fill_size::{MakerOutcome, PerpMatchProgress},
    perp_links::{ClosedOrder, LinkedOrder},
    perp_match_entry::OpenOrderState,
    perp_stored_status::PerpTriggerRule,
    perp_trigger_cleanup::PerpStoredOrder,
    trading::OrderError,
    Address,
};
use node115_assets::{qtys::OverflowSink, PerpAsset};
use node115_orderbook::{
    level_change_record::{Record, Route},
    Book, OrderDescription, OrderRecord, OrderRelations,
};
use std::collections::BTreeSet;
use OrderError::InvalidLayout;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PerpRemoval {
    pub asset: PerpAsset,
    pub order: OrderRecord,
    /// Finalizer argument R9B, distinct from the maker status byte.
    pub code: u8,
}

impl PerpRemoval {
    /// Only the writes at 0x23cfa24..0x23cfaa3. The inactive size words
    /// and trailing padding in a removal have no defined value here.
    pub fn level_change(&self) -> Record {
        removal_record(Route::Perpetual, self.asset.0, &self.order)
    }
}

// 0x23d1bf3 uses the same live offsets in the wider spot record.
pub(crate) fn removal_record(route: Route, asset: u64, order: &OrderRecord) -> Record {
    let mut prefix = [None; 80];
    prefix[..8].copy_from_slice(&2u64.to_le_bytes().map(Some));
    prefix[8..16].copy_from_slice(&3u64.to_le_bytes().map(Some));
    prefix[32..40].copy_from_slice(&order.limit_px.0.to_le_bytes().map(Some));
    prefix[40..48].copy_from_slice(&asset.to_le_bytes().map(Some));
    prefix[48..56].copy_from_slice(&order.oid.to_le_bytes().map(Some));
    prefix[56..76].copy_from_slice(&order.user.map(Some));
    prefix[76] = Some(order.side.as_u8());
    Record { route, prefix }
}

pub(crate) fn clear_peer(book: &mut Book, user: &Address, oid: u64) {
    if let Some(peer) = book
        .find_order_mut(user, oid)
        .and_then(|row| row.peer_oid.take())
    {
        if let Some(other) = book.find_order_mut(user, peer) {
            other.peer_oid = None;
        }
    }
}

pub(crate) struct RemovalPass<'a, S> {
    pub asset: PerpAsset,
    pub book: &'a mut Book,
    pub open_orders: &'a mut OpenOrderState,
    pub window: Option<(u64, f64)>,
    pub sink: &'a mut S,
    /// Closed orders in record order, resting and stored.
    pub closed: Vec<ClosedOrder>,
}

impl<S: OverflowSink> RemovalPass<'_, S> {
    fn stored_mut(&mut self, user: &Address, oid: u64) -> Option<&mut PerpStoredOrder> {
        self.open_orders
            .perp_stored
            .get_mut(&(self.asset, *user))?
            .get_mut(&oid)
    }

    /// Clear the peer link of `oid`, resting or stored, and of its peer.
    fn take_peer(&mut self, user: &Address, oid: u64) -> Option<u64> {
        let peer = match self.book.find_order_mut(user, oid) {
            Some(row) => row.peer_oid.take(),
            None => self.stored_mut(user, oid)?.peer_oid.take(),
        }?;
        if let Some(other) = self.book.find_order_mut(user, peer) {
            other.peer_oid = None;
        } else if let Some(other) = self.stored_mut(user, peer) {
            other.peer_oid = None;
        }
        Some(peer)
    }

    fn detach_child(&mut self, user: &Address, parent: u64, oid: u64) {
        if let Some(row) = self.book.find_order_mut(user, parent) {
            row.child_oids.retain(|&child| child != oid);
        } else if let Some(row) = self.stored_mut(user, parent) {
            row.child_oids.retain(|&child| child != oid);
        }
    }

    /// One order, resting or stored, whose children stay open.
    pub fn close(&mut self, user: &Address, oid: u64, code: u8) -> Result<(), OrderError> {
        if self.book.get_order(oid).is_some_and(|order| &order.user == user) {
            self.remove(user, oid, code)
        } else {
            self.remove_stored(user, oid, code)
        }
    }

    // 0x23ce3e0 / 0x58e2a80 detaches the children that are still present,
    // including stored trigger children in the owner's off-book map (book +0xe8).
    // A fill leaves those children live with parent_oid cleared, unlike a
    // recursive cancellation. A stored order is not in the slab: an activated
    // order that filled is skipped here and leaves its map at the end of the
    // activation, with its links to parent and children as they were.
    fn remove(&mut self, user: &Address, oid: u64, code: u8) -> Result<(), OrderError> {
        let Some(order) = self.book.get_order(oid) else {
            return Ok(());
        };
        if &order.user != user {
            return Err(InvalidLayout);
        }
        let (side, price) = (order.side, order.limit_px);
        let (tif, unspecified) = self.book.order_terms(oid).ok_or(InvalidLayout)?;
        let child_oids = order.child_oids.clone();
        let parent_id = order.parent_oid;
        let children = self
            .open_orders
            .linked_children(self.book, self.asset, user, &child_oids)?;
        for child in child_oids {
            if let Some(row) = self.book.find_order_mut(user, child) {
                row.parent_oid = None;
            } else if let Some(stored) = self.stored_mut(user, child) {
                stored.parent_oid = None;
            }
        }
        self.take_peer(user, oid);
        if let Some(parent) = parent_id {
            self.detach_child(user, parent, oid);
        }
        if let Some((now_ms, seconds)) = self.window {
            self.book
                .expire_level_priority(side, price, now_ms, seconds);
        }
        let order = self
            .book
            .cancel_order(user, oid, self.sink)
            .map_err(|_| InvalidLayout)?;
        // An activated trigger order keeps its description. One of kind 10
        // leaving takes one off the trailing counts (0x5913430;
        // RE-006-i3915-trailing-scan, `rest_then_fill`).
        let kept = self.open_orders.perp_triggered.remove(&(self.asset, oid));
        if kept == Some(OrderDescription::TrailingStopMarket) {
            self.open_orders.perp_trailing.release(*user);
        }
        self.closed.push(ClosedOrder {
            order: LinkedOrder::Resting {
                order,
                tif,
                unspecified,
                kept,
                children,
            },
            code,
        });
        Ok(())
    }

    // 0x23cdb30 / 0x58e0280 copies the child IDs before descending across both
    // resting book orders and stored trigger orders. Each child removal can
    // compact the live vector in the parent.
    pub fn cancel(&mut self, user: &Address, oid: u64, code: u8) -> Result<(), OrderError> {
        let mut stack = vec![(oid, false)];
        let mut path = BTreeSet::new();
        while let Some((id, visited)) = stack.pop() {
            if visited {
                path.remove(&id);
                if self.book.get_order(id).is_some_and(|o| &o.user == user) {
                    self.remove(user, id, code)?;
                } else {
                    self.remove_stored(user, id, code)?;
                }
                continue;
            }
            let children = if let Some(row) = self.book.find_order_mut(user, id) {
                Some(row.child_oids.clone())
            } else {
                self.stored_mut(user, id).map(|row| row.child_oids.clone())
            };
            let Some(children) = children else {
                continue;
            };
            if !path.insert(id) {
                return Err(InvalidLayout);
            }
            stack.push((id, true));
            stack.extend(children.into_iter().rev().map(|child| (child, false)));
        }
        Ok(())
    }

    fn remove_stored(&mut self, user: &Address, oid: u64, code: u8) -> Result<(), OrderError> {
        let Some(row) = self.stored_mut(user, oid) else {
            return Ok(());
        };
        let order = row.clone();
        let children =
            self.open_orders
                .linked_children(self.book, self.asset, user, &order.child_oids)?;
        self.take_peer(user, oid);
        if let Some(parent) = order.parent_oid {
            self.detach_child(user, parent, oid);
        }
        self.open_orders.take_perp_stored(self.asset, user, oid);
        if let Some(cloid) = order.order.cloid {
            self.book.untrack_cloid(*user, cloid, oid);
        }
        self.closed.push(ClosedOrder {
            order: LinkedOrder::Stored { order, children },
            code,
        });
        Ok(())
    }

    /// 0x58f6080: a filled order cancels its peer with code 11, unless the
    /// peer is among the orders that this sweep closes too.
    fn release_peer(
        &mut self,
        user: &Address,
        oid: u64,
        closing: &BTreeSet<u64>,
    ) -> Result<(), OrderError> {
        let peer = match self.book.find_order_mut(user, oid) {
            Some(row) => row.peer_oid,
            None => self.stored_mut(user, oid).and_then(|row| row.peer_oid),
        };
        if let Some(peer) = peer.filter(|id| !closing.contains(id)) {
            // 0x58f6484 names the peer, not the filled order. The two differ
            // when a second pairing took the peer over.
            self.take_peer(user, peer);
            self.cancel(user, peer, 11)?;
        }
        Ok(())
    }

    /// Process the status vector before the cancellation vector (0x23edc0c).
    /// `filled` is an activated order that filled completely: it is closed
    /// after the makers, while it is still a stored order.
    fn finish_makers(
        &mut self,
        progress: &PerpMatchProgress,
        filled: Option<(Address, u64)>,
    ) -> Result<(), OrderError> {
        let own = filled.map(|(user, oid)| MakerOutcome { user, oid, code: 0 });
        let rows = progress.statuses.iter().chain(&own);
        let closing = rows.clone().map(|row| row.oid).collect::<BTreeSet<_>>();
        for row in rows {
            self.release_peer(&row.user, row.oid, &closing)?;
            match row.code {
                0 => self.remove(&row.user, row.oid, 1)?,
                1 => (),
                2 => self.remove(&row.user, row.oid, 5)?,
                _ => return Err(InvalidLayout),
            }
        }
        for row in &progress.cancellations {
            self.cancel(&row.user, row.oid, row.code)?;
        }
        Ok(())
    }
}

impl OpenOrderState {
    /// Take a stored order out of its owner's map and off the open-order and
    /// trailing counts. Links and the client-ID entry are the caller's.
    pub(crate) fn take_perp_stored(
        &mut self,
        asset: PerpAsset,
        user: &Address,
        oid: u64,
    ) -> Option<PerpStoredOrder> {
        let key = (asset, *user);
        let orders = self.perp_stored.get_mut(&key)?;
        let removed = orders.remove(&oid)?;
        if orders.is_empty() {
            self.perp_stored.remove(&key);
        }
        if matches!(removed.rule, PerpTriggerRule::Trailing { .. }) {
            // 0x58f1c20 and the cancel 0x58e0280 take it off the trailing counts.
            self.perp_trailing.release(*user);
        }
        let count = self.counts.entry(*user).or_default();
        *count = count.saturating_sub(1);
        Some(removed)
    }
}

impl Exchange {
    /// Process the status vector before the cancellation vector (0x23edc0c).
    /// This consumes the resting slab entries. The caller handles account
    /// effects and the other records produced by the finalizer.
    pub fn remove_perp_makers(
        &mut self,
        asset: PerpAsset,
        progress: &PerpMatchProgress,
        sink: &mut impl OverflowSink,
    ) -> Result<Vec<PerpRemoval>, OrderError> {
        let now_ms = self.block_time_ms;
        Ok(self
            .unlink_perp_makers(asset, progress, None, now_ms, sink)?
            .into_iter()
            .filter_map(|ClosedOrder { order, code }| match order {
                LinkedOrder::Resting { order, .. } => Some(PerpRemoval { asset, order, code }),
                LinkedOrder::Stored { .. } => None,
            })
            .collect())
    }

    /// Resting and stored orders that a sweep closes, in record order.
    pub(crate) fn unlink_perp_makers(
        &mut self,
        asset: PerpAsset,
        progress: &PerpMatchProgress,
        filled: Option<(Address, u64)>,
        now_ms: u64,
        sink: &mut impl OverflowSink,
    ) -> Result<Vec<ClosedOrder>, OrderError> {
        self.unlink_perp_orders(asset, now_ms, sink, |pass| {
            pass.finish_makers(progress, filled)
        })
    }

    /// 0x58f6080 for an activated order without the resting margin.
    pub(crate) fn unlink_perp_peer(
        &mut self,
        asset: PerpAsset,
        user: &Address,
        oid: u64,
        now_ms: u64,
        sink: &mut impl OverflowSink,
    ) -> Result<Vec<ClosedOrder>, OrderError> {
        self.unlink_perp_orders(asset, now_ms, sink, |pass| {
            pass.release_peer(user, oid, &BTreeSet::new())
        })
    }

    pub(crate) fn unlink_perp_orders<S: OverflowSink>(
        &mut self,
        asset: PerpAsset,
        now_ms: u64,
        sink: &mut S,
        unlink: impl FnOnce(&mut RemovalPass<'_, S>) -> Result<(), OrderError>,
    ) -> Result<Vec<ClosedOrder>, OrderError> {
        let mut pass = RemovalPass {
            asset,
            book: self.perp_books.get_mut(&asset).ok_or(InvalidLayout)?,
            open_orders: &mut self.open_orders,
            window: self
                .priority_window_seconds
                .map(|seconds| (now_ms, seconds)),
            sink,
            closed: Vec::new(),
        };
        unlink(&mut pass)?;
        Ok(pass.closed)
    }
}
