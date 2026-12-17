//! 0x241a3c0, deferred single-book spot events on Linux #115.
//! RE-010-node115-exchange-spot-consumer.
use crate::{
    orchestrator::Exchange,
    spot_fill::SpotFill,
    spot_fill_events::{SpotExecutionEvent, SpotPlacement},
    trading::OrderError,
};
use action_dispatch::accounts::AccountState;
use node115_assets::{OverflowSink, Side};

/// Calls made by the deferred vector consumer, in execution order.
#[derive(Debug)]
pub enum SpotConsumerStep<'a> {
    /// 0x3c0e500 runs before testing the fill price.
    Outcome {
        mode: u8,
        fill: &'a SpotFill,
        side: Side,
    },
    /// 0x3c10000 receives the original price-first layout.
    FeeCredit { fill: &'a SpotFill, side: Side },
    /// Last view of a record before its payload is dropped at 0x282bee0.
    Release {
        event: &'a SpotExecutionEvent,
        prior_base: Option<u64>,
    },
}

impl Exchange {
    /// Detach the pending records before visiting the first one. The fill
    /// vector remains available to the group collector. The caller supplies
    /// the two fee operations and may observe each release.
    pub fn consume_spot_events(
        &mut self,
        accounts: &mut AccountState,
        placement: &mut SpotPlacement,
        mode: u8,
        visit: impl FnMut(&mut Self, &mut AccountState, SpotConsumerStep<'_>) -> Result<(), OrderError>,
    ) -> Result<(), OrderError> {
        let pending = std::mem::take(&mut placement.events);
        self.process_spot_events(accounts, &placement.fills, &pending, mode, visit)
    }

    /// Settle each pending participant once and return the drained records
    /// for observation. The charge in a classified participant's private
    /// copy lasts only until the corresponding release.
    pub fn settle_spot_events(
        &mut self,
        accounts: &mut AccountState,
        placement: &mut SpotPlacement,
        mode: u8,
        sink: &mut impl OverflowSink,
    ) -> Result<Vec<SpotExecutionEvent>, OrderError> {
        use SpotConsumerStep::{FeeCredit, Outcome, Release};
        let pending = std::mem::take(&mut placement.events);
        let mut outcome = None;
        self.process_spot_events(
            accounts,
            &placement.fills,
            &pending,
            mode,
            |ex, accounts, step| {
                match step {
                    Outcome { mode, fill, side } => {
                        outcome = Some(ex.charge_spot_outcome(accounts, fill, side, mode, sink)?);
                    }
                    FeeCredit { fill, side } => {
                        if let Some(row) = outcome {
                            ex.credit_spot_participant(accounts, fill, side, row.charge, sink)?;
                        } else {
                            ex.credit_spot_fill(accounts, fill, side, sink)?;
                        }
                    }
                    Release { .. } => outcome = None,
                }
                Ok(())
            },
        )?;
        Ok(pending)
    }

    fn process_spot_events(
        &mut self,
        accounts: &mut AccountState,
        fills: &[SpotFill],
        events: &[SpotExecutionEvent],
        mode: u8,
        mut visit: impl FnMut(
            &mut Self,
            &mut AccountState,
            SpotConsumerStep<'_>,
        ) -> Result<(), OrderError>,
    ) -> Result<(), OrderError> {
        use SpotConsumerStep::{FeeCredit, Outcome, Release};
        for event in events {
            let mut prior_base = None;
            if let SpotExecutionEvent::Participant { fill, side, .. } = *event {
                let fill = fills.get(fill).ok_or(OrderError::InvalidLayout)?;
                let base = self
                    .spot_meta
                    .universe
                    .get(fill.placement.asset.0 as usize)
                    .ok_or(OrderError::InvalidLayout)?
                    .base;
                if self.spot_orders.classified.contains(&base)
                    || self.spot_orders.token_outcomes.contains_key(&base)
                {
                    visit(self, accounts, Outcome { mode, fill, side })?;
                }
                if fill.price != 0 {
                    visit(self, accounts, FeeCredit { fill, side })?;
                }
                prior_base = Some(self.update_spot_cost_basis(accounts, fill, side)?);
            }
            visit(self, accounts, Release { event, prior_base })?;
        }
        Ok(())
    }
}
