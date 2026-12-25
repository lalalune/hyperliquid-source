//! Stored (untriggered) perpetual trigger orders: placement, lookup and
//! removal as `modify` (0x555d440) and the cancel 0x58e0280 of node #115 do
//! them. Observed by running both whole in tools/x86_115.py
//! (RE-006-i3915-trigger-modify).
//!
//! A trigger order does not rest in the book. 0x58fc770 takes its trigger
//! arm at 0x58fc97e: the open-order cap check 0x5495210 (refusal: rejection
//! 24), the trigger price check against 10^15 and the tick (0x5a01110), then
//! the order is kept in its owner's order map (book +0xe8, owner body +0x20;
//! RE-006-book-peer-links-115) under a new order ID. The owner's open-order
//! count grows by one and the book's client-ID tracker names the new order.
//! No margin is reserved and nothing matches.
use crate::{
    clock::ExchangeTime,
    orchestrator::Exchange,
    perp_order_ids::order_builder,
    perp_stored_status::PerpTriggerRule,
    perp_trigger_cleanup::{PerpStoredOrder, PerpStoredRemoval},
    placement_accounts::AccountMarket,
    trading::{OrderError, PerpOrder, PreparedType},
    Address,
};
use action_wire::user::orders::Builder;
use node115_assets::{PerpAsset, Px, Sz};
use node115_orderbook::{tif_name_codec::Tif, InsertOrderRequest, Tpsl, TriggerCondition};

/// Rejection reason of the open-order cap (0x5495210 on the trigger arm,
/// as 0x2a82220 on the resting path).
const OPEN_ORDER_CAP: u64 = 24;

impl Exchange {
    /// The stored order `oid` of `user` in the market `asset`.
    pub fn perp_stored_order(
        &self,
        asset: PerpAsset,
        user: &Address,
        oid: u64,
    ) -> Option<&PerpStoredOrder> {
        self.open_orders.perp_stored.get(&(asset, *user))?.get(&oid)
    }

    /// Keep a prepared trigger order of `user` (the trigger arm of
    /// 0x58fc770). A refused order still consumes its order ID.
    pub fn store_perp_trigger(
        &mut self,
        user: Address,
        order: &PerpOrder,
        builder: Option<&Builder>,
        now: ExchangeTime,
    ) -> Result<u64, OrderError> {
        let PreparedType::Trigger {
            price,
            market,
            kind,
        } = order.order_type
        else {
            return Err(OrderError::InvalidLayout);
        };
        let tpsl = match kind {
            0 => Tpsl::Tp,
            1 => Tpsl::Sl,
            _ => return Err(OrderError::InvalidLayout),
        };
        let oid = self.next_order_id;
        self.next_order_id = oid.saturating_add(1);
        // 0x58fc9ba -> 0x5495210 (0x549531f): trigger orders (type tag != 2)
        // never reach the privileged or volume-scaled cap above 1,000.
        if !self.open_orders.allows_trigger_store(user) {
            return Err(order.asset.rejection((1 << 63) | OPEN_ORDER_CAP));
        }
        // 0x58fca42..0x58fca9a: trigger price upper bound (10^15) and tick check.
        let decimals = self
            .perp_order_meta(order.asset)?
            .sz_decimals(order.asset)
            .map_err(OrderError::Metadata)?;
        if !crate::trading::valid_tick(price, decimals) {
            return Err(order.asset.rejection((1 << 63) | 9));
        }
        let stored = PerpStoredOrder {
            order: InsertOrderRequest {
                oid,
                user,
                side: order.side,
                limit_px: Px(order.price),
                sz: Sz(order.lots),
                // A stored order has no time in force (its status carries 5).
                tif: Tif::Gtc,
                reduce_only: order.reduce_only,
                timestamp: now.unix_millis(),
                cloid: order.client_id,
                // The stored value keeps the request's builder (Core +0x58)
                // and an activation pays it (RE-006-i3915-builder-orders).
                builder: builder.map(order_builder),
            },
            rule: PerpTriggerRule::Fixed {
                condition: TriggerCondition {
                    is_market: market,
                    trigger_px: Px(price),
                    tpsl,
                },
                // The size option is empty for a zero size (reduce-only).
                unspecified: order.lots == 0,
            },
            parent_oid: None,
            peer_oid: None,
            child_oids: vec![],
        };
        self.open_orders
            .perp_stored
            .entry((order.asset, user))
            .or_default()
            .insert(oid, stored);
        *self.open_orders.counts.entry(user).or_default() += 1;
        // The owner body at book +0xe8 holds the stored order.
        let book = self.perp_books.entry_or_default(order.asset);
        book.note_owner(user);
        if let Some(cloid) = order.client_id {
            book.track_cloid(user, cloid, oid);
        }
        Ok(oid)
    }

    /// Remove the stored order `oid` of `user`, with the status `code` of
    /// its removal (2 for a cancel or a modification). The client-ID entry
    /// goes only if it still names this order. Linked orders are refused.
    pub fn remove_perp_stored(
        &mut self,
        asset: PerpAsset,
        user: &Address,
        oid: u64,
        code: u8,
    ) -> Result<Option<PerpStoredRemoval>, OrderError> {
        let key = (asset, *user);
        let Some(orders) = self.open_orders.perp_stored.get_mut(&key) else {
            return Ok(None);
        };
        let Some(row) = orders.get(&oid) else {
            return Ok(None);
        };
        if row.parent_oid.is_some() || row.peer_oid.is_some() || !row.child_oids.is_empty() {
            return Err(OrderError::InvalidLayout);
        }
        let removed = orders.remove(&oid).expect("present");
        if matches!(removed.rule, PerpTriggerRule::Trailing { .. }) {
            // 0x58f1c20 and the cancel 0x58e0280 take it off the trailing counts.
            self.open_orders.perp_trailing.release(*user);
        }
        if orders.is_empty() {
            self.open_orders.perp_stored.remove(&key);
        }
        let count = self.open_orders.counts.entry(*user).or_default();
        *count = count.saturating_sub(1);
        if let Some(cloid) = removed.order.cloid {
            if let Some(book) = self.perp_books.get_mut(&asset) {
                book.untrack_cloid(*user, cloid, oid);
            }
        }
        Ok(Some(PerpStoredRemoval { removed, code }))
    }
}
