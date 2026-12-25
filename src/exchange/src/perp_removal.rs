//! Deferred maker removal after the ordinary perpetual sweep.
//! Node #115, RE-010-node115-exchange-perp-removal.
use crate::{
    orchestrator::Exchange, perp_fill_size::PerpMatchProgress,
    perp_trigger_cleanup::PerpStoredRemoval, trading::OrderError, Address,
};
use node115_assets::{qtys::OverflowSink, PerpAsset};
use node115_orderbook::{
    detach_from_parent,
    level_change_record::{Record, Route},
    tif_name_codec::Tif,
    Book, OrderRecord, OrderRelations,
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

struct RemovalPass<'a, S> {
    asset: PerpAsset,
    book: &'a mut Book,
    open_orders: &'a mut crate::perp_match_entry::OpenOrderState,
    window: Option<(u64, f64)>,
    sink: &'a mut S,
    removed: Vec<(PerpRemoval, Tif, bool)>,
    /// Stored orders that went with a resting one, each with the number of
    /// `removed` before it.
    stored: Vec<(usize, PerpStoredRemoval)>,
}

/// The two lists of [`RemovalPass`].
type Removed = (
    Vec<(PerpRemoval, Tif, bool)>,
    Vec<(usize, PerpStoredRemoval)>,
);

impl<S: OverflowSink> RemovalPass<'_, S> {
    // 0x23ce3e0 / 0x58e2a80 detaches the children that are still present,
    // including stored trigger children in the owner's off-book map (book +0xe8).
    // A fill leaves those children live with parent_oid cleared, unlike a
    // recursive cancellation.
    fn remove(&mut self, user: &Address, oid: u64, code: u8) -> Result<(), OrderError> {
        let Some(order) = self.book.get_order(oid) else {
            return Ok(());
        };
        if &order.user != user {
            return Err(InvalidLayout);
        }
        let (side, price) = (order.side, order.limit_px);
        let (tif, unspecified) = self.book.order_terms(oid).ok_or(InvalidLayout)?;
        let children = order.child_oids.clone();
        let peer_id = order.peer_oid;
        let parent_id = order.parent_oid;
        for child in children {
            if let Some(row) = self.book.find_order_mut(user, child) {
                row.parent_oid = None;
            } else if let Some(stored) = self
                .open_orders
                .perp_stored
                .get_mut(&(self.asset, *user))
                .and_then(|m| m.get_mut(&child))
            {
                stored.parent_oid = None;
            }
        }
        clear_peer(self.book, user, oid);
        if let Some(peer) = peer_id {
            if let Some(stored) = self
                .open_orders
                .perp_stored
                .get_mut(&(self.asset, *user))
                .and_then(|m| m.get_mut(&peer))
            {
                stored.peer_oid = None;
            }
        }
        detach_from_parent(self.book, user, oid);
        if let Some(parent) = parent_id {
            if let Some(stored) = self
                .open_orders
                .perp_stored
                .get_mut(&(self.asset, *user))
                .and_then(|m| m.get_mut(&parent))
            {
                stored.child_oids.retain(|&c| c != oid);
            }
        }
        if let Some((now_ms, seconds)) = self.window {
            self.book
                .expire_level_priority(side, price, now_ms, seconds);
        }
        let order = self
            .book
            .cancel_order(user, oid, self.sink)
            .map_err(|_| InvalidLayout)?;
        self.removed.push((
            PerpRemoval {
                asset: self.asset,
                order,
                code,
            },
            tif,
            unspecified,
        ));
        Ok(())
    }

    // 0x23cdb30 / 0x58e0280 copies the child IDs before descending across both
    // resting book orders and stored trigger orders. Each child removal can
    // compact the live vector in the parent.
    fn cancel(&mut self, user: &Address, oid: u64, code: u8) -> Result<(), OrderError> {
        let mut stack = vec![(oid, false)];
        let mut path = BTreeSet::new();
        while let Some((id, visited)) = stack.pop() {
            if visited {
                path.remove(&id);
                if self.book.get_order(id).is_some_and(|o| &o.user == user) {
                    self.remove(user, id, code)?;
                } else {
                    self.remove_stored(user, id, code);
                }
                continue;
            }
            let children = if let Some(row) = self.book.find_order_mut(user, id) {
                Some(row.child_oids.clone())
            } else {
                self.open_orders
                    .perp_stored
                    .get(&(self.asset, *user))
                    .and_then(|m| m.get(&id))
                    .map(|row| row.child_oids.clone())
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

    fn remove_stored(&mut self, user: &Address, oid: u64, code: u8) {
        let key = (self.asset, *user);
        let removed = {
            let Some(orders) = self.open_orders.perp_stored.get_mut(&key) else {
                return;
            };
            let Some(row) = orders.remove(&oid) else {
                return;
            };
            if let Some(peer) = row.peer_oid {
                if let Some(other) = orders.get_mut(&peer) {
                    other.peer_oid = None;
                } else if let Some(other) = self.book.find_order_mut(user, peer) {
                    other.peer_oid = None;
                }
            }
            if let Some(parent) = row.parent_oid {
                if let Some(p) = orders.get_mut(&parent) {
                    p.child_oids.retain(|&c| c != oid);
                } else if let Some(p) = self.book.find_order_mut(user, parent) {
                    p.child_oids.retain(|&c| c != oid);
                }
            }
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
            self.book.untrack_cloid(*user, cloid, oid);
        }
        let removal = PerpStoredRemoval { removed, code };
        self.stored.push((self.removed.len(), removal));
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
        Ok(self
            .remove_perp_makers_at(asset, progress, self.block_time_ms, sink)?
            .0
            .into_iter()
            .map(|(removed, _, _)| removed)
            .collect())
    }

    pub(crate) fn remove_perp_makers_at(
        &mut self,
        asset: PerpAsset,
        progress: &PerpMatchProgress,
        now_ms: u64,
        sink: &mut impl OverflowSink,
    ) -> Result<Removed, OrderError> {
        let book = self.perp_books.get_mut(&asset).ok_or(InvalidLayout)?;
        let mut pass = RemovalPass {
            asset,
            book,
            open_orders: &mut self.open_orders,
            window: self
                .priority_window_seconds
                .map(|seconds| (now_ms, seconds)),
            sink,
            removed: Vec::new(),
            stored: Vec::new(),
        };
        let scheduled = progress
            .statuses
            .iter()
            .map(|row| row.oid)
            .collect::<BTreeSet<_>>();
        for row in &progress.statuses {
            let peer = pass
                .book
                .find_order_mut(&row.user, row.oid)
                .and_then(|r| r.peer_oid);
            if let Some(peer) = peer.filter(|id| !scheduled.contains(id)) {
                clear_peer(pass.book, &row.user, peer);
                pass.cancel(&row.user, peer, 11)?;
            }
            match row.code {
                0 => pass.remove(&row.user, row.oid, 1)?,
                1 => (),
                2 => pass.remove(&row.user, row.oid, 5)?,
                _ => return Err(InvalidLayout),
            }
        }
        for row in &progress.cancellations {
            pass.cancel(&row.user, row.oid, row.code)?;
        }
        Ok((pass.removed, pass.stored))
    }
}
