//! Spot price iterator and FIFO slots at 0x23f16c4 on node #115.
//! RE-010-node115-exchange-spot-sweep.
use crate::{
    orchestrator::Exchange, perp_fill_size::MatchContext, perp_sweep::SweepContext,
    spot_book_entry::SpotBookOrder, spot_fill::SpotFill, spot_fill_size::SpotMatchProgress,
    trading::OrderError,
};
use node115_assets::OverflowSink;
use node115_orderbook::{tif_name_codec::Tif, would_cross};
use OrderError::InvalidLayout;

#[derive(Debug, PartialEq, Eq)]
pub struct SpotSweep {
    pub progress: SpotMatchProgress,
    pub fills: Vec<SpotFill>,
    /// A nonempty remainder can still be submitted to the resting checks.
    pub rest: bool,
}

impl Exchange {
    /// Walk an admitted ordinary limit up to the deferred order updates.
    /// Changes to account balances and resting quantities are live at
    /// the next maker. The sweep itself leaves all slots linked.
    pub fn sweep_spot_levels(
        &mut self,
        pending: &SpotBookOrder,
        context: SweepContext<'_>,
        sink: &mut impl OverflowSink,
    ) -> Result<SpotSweep, OrderError> {
        let order = &pending.order;
        let asset = pending.asset;
        if order.sz.is_zero() || order.user != context.order.user {
            return Err(InvalidLayout);
        }
        let mut result = SpotSweep {
            progress: SpotMatchProgress {
                remaining: order.sz,
                ..Default::default()
            },
            fills: Vec::new(),
            rest: matches!(order.tif, Tif::Gtc | Tif::Alo),
        };
        let mut maker = self
            .spot_orders
            .books
            .get(&asset)
            .and_then(|book| book.best_order(order.side.opposite()))
            .cloned();
        let mut current = None;
        while let Some(row) = maker {
            if current != Some(row.limit_px) {
                if !would_cross(order.side, order.limit_px, Some(row.limit_px)) {
                    break;
                }
                if !self.spot_price_allowed(asset, order.side, row.limit_px)? {
                    if result.fills.is_empty() {
                        return Err(OrderError::Market {
                            external: self.external_spot(asset, context.accounts)?,
                            reason: (1_u64 << 63) | 19,
                        });
                    }
                    result.rest = false;
                    break;
                }
                current = Some(row.limit_px);
            }
            let step = self.match_spot_slot(
                pending,
                row.oid,
                &mut result.progress,
                MatchContext {
                    accounts: context.accounts,
                    mode: context.mode,
                    maker: context.maker_builders.get(&row.oid),
                    taker: context.taker_builder,
                    time: context.order.now,
                },
                sink,
            )?;
            if let Some(fill) = step.fill {
                result.fills.push(fill);
            }
            if let (Some(error), true) = (step.size.taker_error, result.fills.is_empty()) {
                return Err(error);
            }
            if result.progress.remaining.is_zero() {
                result.rest = false;
                break;
            }
            let book = self.spot_orders.books.get(&asset).ok_or(InvalidLayout)?;
            maker = book
                .next_resting_order(&row, step.size.taker_error.is_some())
                .cloned();
        }
        Ok(result)
    }
}
