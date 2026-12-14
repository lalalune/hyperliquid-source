//! Node #115 single-order wrappers. See RE-010-node115-exchange-placement-gate.
use crate::{
    builder_fees::OrderAccounts,
    margin_acceptance::PerpSubmissionError,
    orchestrator::Exchange,
    placement::{Placement, PlacementBatch, PlacementGroup, PlacementRequest},
    placement_accounts::PlacementState,
    resting_priority::RestingAsset,
    trading::{OrderContext, OrderError, PreparedOrder},
    Address,
};
use action_dispatch::order_batch::Batch;
use action_wire::user::orders::Grouping;
use node115_assets::{PerpAsset, Px, Side, SpotAsset, Token};
use std::time::Instant;

/// +0xb60 and +0xb68, shared by spot and perpetual orders.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PlacementCounters {
    pub attempts: u64,
    pub successes: u64,
}

/// Inputs to the optional observer at +0x4278. The clock is local and
/// monotonic, separate from exchange time.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct PlacementEvent {
    pub user: Address,
    pub start: Instant,
    pub result: Result<PlacementMetrics, OrderError>,
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct PlacementMetrics {
    pub side: Side,
    pub notional: f64,
    pub relative_midpoint: Option<f64>,
}

pub type PlacementObserver<'a> = dyn FnMut(PlacementEvent) + 'a;

pub trait PlacementMarket: RestingAsset {
    const NOTIONAL_DIVISOR: f64;
    fn check_placement(self, exchange: &Exchange) -> Result<(), OrderError>;
    fn best_prices(self, exchange: &Exchange) -> (Option<Px>, Option<Px>);
}

impl PlacementMarket for PerpAsset {
    const NOTIONAL_DIVISOR: f64 = 1_000_000.0;
    fn check_placement(self, exchange: &Exchange) -> Result<(), OrderError> {
        if self.pdi().0 as usize >= exchange.dex_registry.len() {
            return Err(OrderError::InvalidLayout);
        }
        Ok(())
    }
    fn best_prices(self, exchange: &Exchange) -> (Option<Px>, Option<Px>) {
        exchange.perp_books.bbo(&self)
    }
}

impl PlacementMarket for SpotAsset {
    const NOTIONAL_DIVISOR: f64 = 100_000_000.0;
    fn check_placement(self, exchange: &Exchange) -> Result<(), OrderError> {
        // 0x2c6b51c..0x2c6b5a0. A hit skips the metadata lookup.
        if !exchange.spot_orders.placement_pairs.contains(&self) {
            let pair = exchange
                .spot_meta
                .universe
                .get(self.0 as usize)
                .ok_or(OrderError::InvalidLayout)?;
            if pair.quote == Token(0) {
                return Err(OrderError::SpotAssetOutOfRange(self));
            }
        }
        Ok(())
    }
    fn best_prices(self, exchange: &Exchange) -> (Option<Px>, Option<Px>) {
        exchange
            .spot_orders
            .books
            .get(&self)
            .map_or((None, None), |book| book.bbo())
    }
}

impl<A: PlacementMarket> PlacementRequest<'_, A> {
    fn metrics(&self, exchange: &Exchange) -> Result<PlacementMetrics, OrderError> {
        let row = self.order;
        let notional = row
            .price
            .checked_mul(row.lots)
            .filter(|&v| v < i64::MAX as u64)
            .ok_or(OrderError::InvalidLayout)?;
        let (bid, ask) = row.asset.best_prices(exchange);
        let relative_midpoint = bid
            .zip(ask)
            .filter(|(b, a)| b.0 != 0 && a.0 != 0)
            .map(|(b, a)| b.0.midpoint(a.0) as f64 / row.price as f64 - 1.0);
        Ok(PlacementMetrics {
            side: row.side,
            notional: notional as f64 / A::NOTIONAL_DIVISOR,
            relative_midpoint,
        })
    }
}

impl Exchange {
    /// 0x2c6a640 and 0x2c6b3b0. The inner operation sees the incremented
    /// attempt count. Only its success and the post-execution book can
    /// produce metrics. A rejected spot pair also reaches the error hook.
    pub fn place_one<A: PlacementMarket>(
        &mut self,
        request: &PlacementRequest<'_, A>,
        observer: Option<&mut PlacementObserver<'_>>,
        execute: impl FnOnce(&mut Self, &PlacementRequest<'_, A>) -> Result<Placement<A>, OrderError>,
    ) -> Result<Placement<A>, OrderError> {
        let start = Instant::now();
        self.placement_counters.attempts = self.placement_counters.attempts.saturating_add(1);
        let result = request
            .order
            .asset
            .check_placement(self)
            .and_then(|()| execute(self, request));
        if result.is_ok() {
            self.placement_counters.successes = self.placement_counters.successes.saturating_add(1);
        }
        if let Some(report) = observer {
            let outcome = match &result {
                Ok(_) => Ok(request.metrics(self)?),
                Err(error) => Err(*error),
            };
            report(PlacementEvent {
                user: request.user,
                start,
                result: outcome,
            });
        }
        result
    }
}

impl<'a, A> PlacementGroup<'a, A> {
    fn ordinary(
        batch: &'a Batch,
        user: Address,
        rows: &'a [PreparedOrder<A>],
    ) -> Result<Self, OrderError> {
        let bid = match batch.grouping {
            Grouping::Na => 0,
            Grouping::P(v) => v,
            Grouping::NormalTpsl | Grouping::PositionTpsl => return Err(OrderError::InvalidLayout),
        };
        Ok(Self {
            user,
            rows,
            builder: batch.builder.as_ref(),
            bid,
        })
    }
}

impl Exchange {
    fn place_group<A: PlacementMarket, S: PlacementState>(
        &mut self,
        group: PlacementGroup<'_, A>,
        accounts: &OrderAccounts<'_>,
        state: &mut S,
        mut observer: Option<&mut PlacementObserver<'_>>,
        mut execute: impl FnMut(
            &mut Self,
            &mut S,
            &PlacementRequest<'_, A>,
        ) -> Result<Placement<A>, OrderError>,
    ) -> Result<PlacementBatch<OrderError>, OrderError> {
        self.place_and_settle(group, accounts, state, |ex, state, request| {
            ex.place_one(request, observer.as_deref_mut(), |ex, r| {
                execute(ex, state, r)
            })
        })
    }

    /// A dispatcher-checked spot batch. The callback supplies the operation
    /// at 0x22e7ad0 and may change both the book and the account ledgers.
    pub fn submit_spot_orders<S: PlacementState>(
        &mut self,
        batch: &Batch,
        context: &OrderContext,
        accounts: &OrderAccounts<'_>,
        state: &mut S,
        observer: Option<&mut PlacementObserver<'_>>,
        execute: impl FnMut(
            &mut Self,
            &mut S,
            &PlacementRequest<'_, SpotAsset>,
        ) -> Result<Placement<SpotAsset>, OrderError>,
    ) -> Result<PlacementBatch<OrderError>, OrderError> {
        let rows = self.validate_spot_orders(batch, context, accounts, state.accounts())?;
        let group = PlacementGroup::ordinary(batch, context.user, &rows)?;
        self.place_group(group, accounts, state, observer, execute)
    }

    /// Ordinary and priority groups from the perpetual branch of arm 14.
    /// The callback supplies the inner 0x2c3a010 operation. The two TP/SL
    /// groups have separate consumers and are outside this entry point.
    pub fn submit_ordinary_perp_orders<S: PlacementState>(
        &mut self,
        batch: &Batch,
        context: &OrderContext,
        accounts: &OrderAccounts<'_>,
        state: &mut S,
        observer: Option<&mut PlacementObserver<'_>>,
        execute: impl FnMut(
            &mut Self,
            &mut S,
            &PlacementRequest<'_, PerpAsset>,
        ) -> Result<Placement<PerpAsset>, OrderError>,
    ) -> Result<PlacementBatch<OrderError>, PerpSubmissionError> {
        let rows = self
            .validate_perp_orders(batch, context, accounts, state.accounts())
            .map_err(PerpSubmissionError::Preparation)?;
        let group = PlacementGroup::ordinary(batch, context.user, &rows)
            .map_err(|_| PerpSubmissionError::InvalidState)?;
        self.accept_perp_margin_tables(context.user, &rows)?;
        self.place_group(group, accounts, state, observer, execute)
            .map_err(|_| PerpSubmissionError::InvalidState)
    }
}
