//! Ordinary opposing-level traversal at 0x23ece68 on node #115.
//! RE-010-node115-exchange-perp-sweep.
use crate::{
    orchestrator::Exchange,
    perp_distribution::SettledPerpFill,
    perp_fill_margin::PerpFill,
    perp_fill_size::{MatchContext, PerpMatchProgress},
    perp_match_entry::PerpMatchEntry,
    placement_accounts::AccountMarket,
    trading::{OrderContext, OrderError},
};
use action_dispatch::accounts::AccountState;
use action_wire::user::orders::Builder;
use node115_assets::{qtys::OverflowSink, Px, Sz};
use node115_orderbook::matching::would_cross;
use std::collections::BTreeMap;
use OrderError::InvalidLayout;

pub struct SweepContext<'a, A = AccountState> {
    pub order: &'a OrderContext,
    pub accounts: &'a mut A,
    pub mode: u8,
    /// Explicit spot inputs. A perpetual sweep uses the orders themselves.
    pub maker_builders: &'a BTreeMap<u64, Builder>,
    pub taker_builder: Option<&'a Builder>,
}

#[derive(Debug, PartialEq, Eq)]
pub struct PerpSweep {
    pub progress: PerpMatchProgress,
    pub fills: Vec<(PerpFill, SettledPerpFill)>,
    /// The caller may submit remaining lots to resting risk.
    pub rest: bool,
}

impl Exchange {
    /// Consume the still-linked makers from an admitted crossing order.
    /// Removal and resting insertion take place after this iterator ends.
    pub fn sweep_perp_levels(
        &mut self,
        mut entry: PerpMatchEntry,
        context: SweepContext<'_, impl crate::perp_retry::MatchAccounts>,
        sink: &mut impl OverflowSink,
    ) -> Result<PerpSweep, OrderError> {
        let order = entry.pending.order;
        let asset = order.asset;
        if !order.crosses || order.lots == 0 || context.order.user != order.user {
            return Err(InvalidLayout);
        }
        let mut result = PerpSweep {
            progress: PerpMatchProgress {
                remaining: Sz(order.lots),
                ..Default::default()
            },
            fills: Vec::new(),
            rest: !order.immediate,
        };
        let book = self.perp_books.get(&asset).ok_or(InvalidLayout)?;
        let mut maker = book.best_order(order.side.opposite()).cloned();
        let mut current = None;
        while let Some(row) = maker {
            if current != Some(row.limit_px) {
                if !would_cross(order.side, Px(order.price), Some(row.limit_px)) {
                    break;
                }
                if !self.perp_price_allowed(asset, order.side, row.limit_px, context.order)? {
                    if result.fills.is_empty() {
                        return Err(asset.rejection((1 << 63) | 19));
                    }
                    result.rest = false;
                    break;
                }
                current = Some(row.limit_px);
                entry.price = row.limit_px;
            }
            let step = self.match_perp_maker(
                &entry,
                &row,
                &mut result.progress,
                MatchContext {
                    accounts: context.accounts,
                    mode: context.mode,
                    maker: None,
                    taker: None,
                    time: context.order.now,
                },
                sink,
            )?;
            if let Some(fill) = step.fill {
                result.fills.push(fill);
            }
            if let (Some(error), true) = (step.taker_error, result.fills.is_empty()) {
                return Err(error);
            }
            if result.progress.remaining.is_zero() {
                result.rest = false;
                break;
            }
            let book = self.perp_books.get(&asset).ok_or(InvalidLayout)?;
            maker = book
                .next_resting_order(&row, step.taker_error.is_some())
                .cloned();
        }
        Ok(result)
    }
}
