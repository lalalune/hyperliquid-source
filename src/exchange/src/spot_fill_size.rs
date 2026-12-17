//! Resting spot quantity and maker outcomes, #115 at 0x23f20a6.
//! RE-010-node115-exchange-spot-fill-size.
use crate::{
    orchestrator::Exchange,
    perp_fill_size::{FillSizes, MatchContext, MatchProgress},
    perp_match_size::MakerStatus,
    spot_book_entry::SpotBookOrder,
    spot_fill::SpotMatch,
    trading::OrderError,
};
use node115_assets::{OverflowSink, Px, SpotAsset, Sz};
use node115_orderbook::{level_change_record::Route, OrderRecord};
use OrderError::InvalidLayout;

/// The optional user collection starts absent at 0x23f155d.
pub type SpotMatchProgress = MatchProgress<()>;

impl SpotMatchProgress {
    pub fn record(
        &mut self,
        asset: SpotAsset,
        maker: &OrderRecord,
        status: MakerStatus,
        sizes: Option<FillSizes>,
        sink: &mut impl OverflowSink,
    ) {
        self.apply_maker((Route::Spot, asset.0), maker, status, sizes, sink);
    }
}

impl Exchange {
    /// Consume one selected slot. Completed and cancelled orders remain
    /// linked until the caller drains the outcome lists after traversal.
    pub fn match_spot_slot(
        &mut self,
        pending: &SpotBookOrder,
        oid: u64,
        progress: &mut SpotMatchProgress,
        context: MatchContext<'_>,
        sink: &mut impl OverflowSink,
    ) -> Result<SpotMatch, OrderError> {
        let asset = pending.asset;
        let maker = self
            .spot_orders
            .books
            .get(&asset)
            .and_then(|b| b.get_order(oid))
            .ok_or(InvalidLayout)?
            .clone();
        let matched =
            self.match_spot_maker(pending, &maker, progress.remaining.0, context, sink)?;
        progress.remaining = Sz(matched.size.taker_lots);
        let sizes = if let Some(fill) = &matched.fill {
            let traded = Sz(fill.placement.lots);
            let maker_remaining = self
                .spot_orders
                .books
                .get_mut(&asset)
                .ok_or(InvalidLayout)?
                .record_resting_fill(oid, traded, sink)
                .ok_or(InvalidLayout)?;
            Some(FillSizes {
                price: Px(fill.price),
                traded,
                maker_remaining,
            })
        } else {
            None
        };
        progress.record(asset, &maker, matched.size.maker, sizes, sink);
        Ok(matched)
    }
}
