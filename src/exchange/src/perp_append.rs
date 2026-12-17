//! Ordinary perpetual insertion after the call at 0x23ee00b.
//! RE-010-node115-exchange-perp-append on Linux #115.
use crate::{orchestrator::Exchange, perp_match_entry::PerpMatchEntry, trading::OrderError};
use node115_assets::{qtys::OverflowSink, Sz};
use node115_orderbook::{
    level_change_record::{Record, Route},
    InsertOrderRequest,
};

impl Exchange {
    /// Refresh the price level and link the already-reserved remainder.
    /// Retain the requested size for release and use the live lots for depth.
    pub fn append_perp_rest(
        &mut self,
        entry: &PerpMatchEntry,
        sink: &mut impl OverflowSink,
    ) -> Result<Record, OrderError> {
        let order = entry.pending.order;
        if order.immediate
            || order.crosses
            || order.price == 0
            || order.price > i64::MAX as u64
            || order.lots == 0
            || order.lots > entry.requested_lots
            || order.price != entry.price.0
        {
            return Err(OrderError::InvalidLayout);
        }
        let mut request = entry.pending.as_book_request();
        request.sz = Sz(entry.requested_lots);
        let priority = (order.bid != 0).then_some(order.bid);
        let book = self.perp_books.entry_or_default(order.asset);
        if let Some(seconds) = self.priority_window_seconds {
            book.expire_level_priority(order.side, entry.price, order.timestamp, seconds);
        }
        let before = book
            .append_resting(&request, Sz(order.lots), priority, sink)
            .map_err(|_| OrderError::InvalidLayout)?;
        let count = self.open_orders.counts.entry(order.user).or_default();
        *count = count.saturating_add(1);

        Ok(append_record(
            Route::Perpetual,
            order.asset.0,
            &request,
            Sz(order.lots),
            before,
        ))
    }
}

// 0x23cd3ff..0x23cd437 and 0x23cd834..0x23cd85e write the
// same live prefix. +16 is live only for insertion before a slot.
pub(crate) fn append_record(
    route: Route,
    asset: u64,
    request: &InsertOrderRequest,
    remaining: Sz,
    before: Option<u64>,
) -> Record {
    let mut prefix = [None; 80];
    prefix[..8].copy_from_slice(&2u64.to_le_bytes().map(Some));
    prefix[8..16].copy_from_slice(&u64::from(before.is_some()).to_le_bytes().map(Some));
    if let Some(id) = before {
        prefix[16..24].copy_from_slice(&id.to_le_bytes().map(Some));
    }
    prefix[24..32].copy_from_slice(&remaining.0.to_le_bytes().map(Some));
    prefix[32..40].copy_from_slice(&request.limit_px.0.to_le_bytes().map(Some));
    prefix[40..48].copy_from_slice(&asset.to_le_bytes().map(Some));
    prefix[48..56].copy_from_slice(&request.oid.to_le_bytes().map(Some));
    prefix[56..76].copy_from_slice(&request.user.map(Some));
    prefix[76] = Some(request.side.as_u8());
    Record { route, prefix }
}
