//! Spot book disposition after the maker pass on Linux #115.
//! RE-010-node115-exchange-spot-remainder.
use crate::{
    orchestrator::Exchange,
    perp_sweep::SweepContext,
    placement::PlacementRequest,
    spot_book_entry::SpotBookOrder,
    spot_removal::SpotRemoval,
    spot_sweep::SpotSweep,
    trading::{OrderContext, OrderError},
};
use action_dispatch::accounts::AccountState;
use node115_assets::{OverflowSink, SpotAsset, Sz};
use node115_orderbook::level_change_record::Record;

pub type SpotExecutionContext<'a> = crate::perp_remainder::PerpExecutionContext<'a>;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SpotRemainder {
    pub remaining: Sz,
    pub traded: Sz,
    pub has_fills: bool,
    pub rest: bool,
}

impl From<&SpotSweep> for SpotRemainder {
    fn from(sweep: &SpotSweep) -> Self {
        Self {
            remaining: sweep.progress.remaining,
            traded: sweep.progress.traded,
            has_fills: !sweep.fills.is_empty(),
            rest: sweep.rest,
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum SpotDisposition {
    Resting(Record),
    Closed { unfilled: Sz },
}

#[derive(Debug, PartialEq, Eq)]
pub struct SpotExecution {
    pub pending: SpotBookOrder,
    pub sweep: SpotSweep,
    pub removals: Vec<SpotRemoval>,
    /// A late rejection retains the preceding maker updates.
    pub disposition: Result<SpotDisposition, OrderError>,
}

impl Exchange {
    /// 0x23f2ec3. Only the remaining size is reserved at the limit.
    /// When a rest check fails after a fill, close the incoming order.
    pub fn finish_spot_remainder(
        &mut self,
        pending: &SpotBookOrder,
        after: SpotRemainder,
        accounts: &mut AccountState,
        sink: &mut impl OverflowSink,
    ) -> Result<SpotDisposition, OrderError> {
        let original = pending.order.sz;
        if after.remaining > original || (after.rest && after.remaining.is_zero()) {
            return Err(OrderError::InvalidLayout);
        }
        if after.rest {
            match self.reserve_spot_rest(pending, after.remaining.0, accounts) {
                Ok(_) => {
                    return self
                        .append_spot_rest(pending, after.remaining, sink)
                        .map(SpotDisposition::Resting)
                }
                Err(OrderError::Market { .. }) if after.has_fills => (),
                Err(error) => return Err(error),
            }
        } else if !after.has_fills {
            return Err(OrderError::Market {
                external: self.external_spot(pending.asset, accounts)?,
                reason: (1_u64 << 63) | 8,
            });
        }
        // At 0x23f3d18 the clipped remainder may already be zero.
        Ok(SpotDisposition::Closed {
            unfilled: original.sat_sub(after.traded, sink),
        })
    }

    /// Execute an ordinary, already prepared limit through the book reply.
    /// The caller collects deferred events and handles rejection IDs.
    pub fn execute_spot_limit(
        &mut self,
        request: &PlacementRequest<'_, SpotAsset>,
        context: &OrderContext,
        execution: SpotExecutionContext<'_>,
        priority_alo: bool,
        sink: &mut impl OverflowSink,
    ) -> Result<SpotExecution, OrderError> {
        if request.user != context.user {
            return Err(OrderError::InvalidLayout);
        }
        let accounts = execution.accounts;
        let pending = self.allocate_spot_limit(request, accounts, context.now, priority_alo)?;
        let sweep = self.sweep_spot_levels(
            &pending,
            SweepContext {
                order: context,
                accounts,
                mode: execution.mode,
                maker_builders: execution.maker_builders,
                taker_builder: request.builder,
            },
            sink,
        )?;
        let removals =
            self.remove_spot_makers(pending.asset, &sweep.progress, accounts, context.now, sink)?;
        let disposition =
            match self.finish_spot_remainder(&pending, (&sweep).into(), accounts, sink) {
                Err(error @ OrderError::Market { .. }) => Err(error),
                other => Ok(other?),
            };
        Ok(SpotExecution {
            pending,
            sweep,
            removals,
            disposition,
        })
    }
}
