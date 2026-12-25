//! Per-owner reduce-only FIFO at 0x23ef1fd..0x23efa0b.
//! RE-010-node115-exchange-perp-reduce-queue on Linux #115.
use crate::{
    perp_fill_size::{MakerOutcome, PerpMatchProgress},
    trading::OrderError,
    Address,
};
use node115_assets::{qtys::OverflowSink, PerpAsset, Side, Sz};
use node115_orderbook::Book;
use OrderError::InvalidLayout;

impl PerpMatchProgress {
    fn shrink_resting(
        &mut self,
        book: &mut Book,
        asset: PerpAsset,
        oid: u64,
        new_size: Sz,
        sink: &mut impl OverflowSink,
    ) -> Result<(), OrderError> {
        let order = book.get_order(oid).ok_or(InvalidLayout)?;
        let delta = order.sz.0.checked_sub(new_size.0).ok_or(InvalidLayout)?;
        if delta != 0 {
            self.record_replacement(asset, order, new_size);
            book.reduce_resting_size(oid, Sz(delta), sink)
                .ok_or(InvalidLayout)?;
        }
        Ok(())
    }

    /// Start a separate finalization pass for one affected owner. Consume
    /// its cancellations before processing the next owner's queue.
    pub fn reconcile_reductions(
        book: &mut Book,
        asset: PerpAsset,
        user: Address,
        position: i64,
        sink: &mut impl OverflowSink,
    ) -> Result<Self, OrderError> {
        let mut pass = Self::default();
        book.note_owner(user); // #115 0x5904899..0x59048a1 includes fill-only owners.
        let mut queue = book.take_reduce_only_orders(&user);
        let cancel = |oid| MakerOutcome {
            user,
            oid,
            code: 10,
        };
        // 0x2346ea0 filters both slices of a possibly wrapped deque.
        queue.retain(|&(oid, _)| {
            let Some(order) = book.get_order(oid) else {
                return false;
            };
            if position == 0 || (position > 0) != (order.side == Side::Ask) {
                pass.cancellations.push(cancel(oid));
                return false;
            }
            true
        });
        let limit = position.unsigned_abs();
        let mut total = Sz(0);
        for &(oid, cap) in &queue {
            let order = book.get_order(oid).ok_or(InvalidLayout)?;
            let lots = Sz(order.sz.0.min(limit).min(cap.map_or(limit, |sz| sz.0)));
            pass.shrink_resting(book, asset, oid, lots, sink)?;
            total = total.sat_add(lots, sink);
        }
        // 0x23ef779. Whole orders are left live for recursive cancellation,
        // only the partial front order gets another replacement record.
        while total.0 > limit {
            let Some(&(oid, _)) = queue.front() else {
                break;
            };
            let excess = total.0 - limit;
            let size = book.get_order(oid).ok_or(InvalidLayout)?.sz.0;
            if size > excess {
                pass.shrink_resting(book, asset, oid, Sz(size - excess), sink)?;
                break;
            }
            queue.pop_front();
            pass.cancellations.push(cancel(oid));
            total.0 -= size;
        }
        book.restore_reduce_only_orders(user, queue);
        Ok(pass)
    }
}
