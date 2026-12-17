//! Resting spot insertion at 0x23f30b3..0x23f3ceb.
//! RE-010-node115-exchange-spot-append on Linux #115.
use crate::{
    orchestrator::Exchange, perp_append::append_record, spot_book_entry::SpotBookOrder,
    trading::OrderError,
};
use node115_assets::{OverflowSink, Sz};
use node115_orderbook::{
    level_change_record::{Record, Route},
    tif_name_codec::Tif,
};

impl Exchange {
    /// Link a reserved spot order, retaining the original size in the
    /// slot. The caller must already hold the remaining quantity.
    pub fn append_spot_rest(
        &mut self,
        pending: &SpotBookOrder,
        remaining: Sz,
        sink: &mut impl OverflowSink,
    ) -> Result<Record, OrderError> {
        let row = &pending.order;
        if !matches!(row.tif, Tif::Gtc | Tif::Alo)
            || row.reduce_only
            || row.limit_px.0 == 0
            || row.limit_px.0 > i64::MAX as u64
            || remaining.0 == 0
            || remaining.0 > row.sz.0
        {
            return Err(OrderError::InvalidLayout);
        }
        let book = self.spot_orders.book_mut(pending.asset);
        if let Some(seconds) = self.priority_window_seconds {
            book.expire_level_priority(row.side, row.limit_px, row.timestamp, seconds);
        }
        let priority = (pending.priority != 0).then_some(pending.priority);
        let before = book
            .append_resting(row, remaining, priority, sink)
            .map_err(|_| OrderError::InvalidLayout)?;
        let count = self.open_orders.counts.entry(row.user).or_default();
        *count = count.saturating_add(1);
        Ok(append_record(
            Route::Spot,
            pending.asset.0,
            row,
            remaining,
            before,
        ))
    }
}
