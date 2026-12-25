//! Taker-side charges and the successful placement projection.
//! RE-010-node115-exchange-perp-fill-priority on Linux #115.
use crate::{
    builder_fees::OrderAccounts,
    margin_acceptance::PerpSubmissionError,
    orchestrator::Exchange,
    perp_fill_margin::PerpFill,
    perp_order_ids::PerpInsertion,
    perp_pretrade::PerpPretrade,
    perp_remainder::{PerpDisposition, PerpExecution, PerpExecutionContext},
    perp_rest_risk::RestOverflow,
    placement::{Placement, PlacementBatch, PlacementFill},
    placement_gate::PlacementObserver,
    trading::OrderError,
};
use action_dispatch::{
    account_preparation::Book,
    order_batch::Batch,
    selection::{Admission, HandlerContext},
};
use action_wire::user::orders::Builder;
use node115_assets::{qtys::OverflowSink, PerpAsset, Side};
use std::collections::BTreeMap;

impl Exchange {
    /// 0x22eff76 selects the taker's bid. The maker pays no second
    /// charge on the already prioritized resting order.
    pub fn perp_placement_fill(
        &self,
        fill: &PerpFill,
        bid: u32,
    ) -> Result<PlacementFill<PerpAsset>, OrderError> {
        let mut priority = [None; 2];
        if bid != 0 {
            let amount = match self.priority_charge(fill.asset, bid, fill.price, fill.lots) {
                Ok(value) => value,
                // 0x22f00c9 drops the status, then keeps a present zero.
                Err(OrderError::Status(_)) => 0,
                Err(fault) => return Err(fault),
            };
            priority[fill.taker_side.as_u8() as usize] = Some(amount);
        }
        Ok(PlacementFill {
            asset: fill.asset,
            lots: fill.lots,
            notional: fill.notional,
            priority,
            second_side: fill.taker_side == Side::Ask,
        })
    }
}

impl PerpExecution {
    /// Project the successful order while the same quote and HYPE token
    /// prices are live, before collecting the group or debiting priority.
    pub fn placement(&self, exchange: &Exchange) -> Result<Placement<PerpAsset>, OrderError> {
        let pending = &self.entry.pending;
        Ok(Placement {
            oid: pending.oid,
            client_id: pending.order.client_id,
            fills: self
                .sweep
                .fills
                .iter()
                .map(|(fill, _)| exchange.perp_placement_fill(fill, pending.order.bid))
                .collect::<Result<_, _>>()?,
            check_resting_priority: matches!(self.disposition, PerpDisposition::Resting(_)),
        })
    }
}

/// Inputs that remain live throughout the checked ordinary placement group.
pub struct PerpBatchContext<'a, 'state, B> {
    pub pretrade: PerpPretrade<'a>,
    pub handler: &'a HandlerContext,
    pub admission: &'a mut Admission<'state>,
    pub book: &'a mut B,
    /// Caller-visible mirror of placement and removal events.
    /// The live order carries the terms used for matching.
    pub maker_builders: &'a mut BTreeMap<u64, Builder>,
}

#[derive(Debug, PartialEq)]
pub struct PerpBatchResult {
    pub batch: PlacementBatch<OrderError>,
    /// Rows reaching ID allocation, including rejections. An earlier account
    /// failure has a reply but no corresponding order record.
    pub orders: BTreeMap<usize, PerpInsertion<PerpExecution>>,
}

impl Exchange {
    /// Complete the ordinary limit and trigger path (`Grouping::Na` / `P`)
    /// from raw, dispatcher-checked perp rows to individual replies and the
    /// single group priority debit.
    pub fn execute_perp_batch<B: Book>(
        &mut self,
        batch: &Batch,
        accounts: &OrderAccounts<'_>,
        context: PerpBatchContext<'_, '_, B>,
        observer: Option<&mut PlacementObserver<'_>>,
        sink: &mut impl OverflowSink,
        mut report: impl FnMut(RestOverflow),
    ) -> Result<PerpBatchResult, PerpSubmissionError> {
        let mut orders = BTreeMap::new();
        let PerpBatchContext {
            pretrade,
            handler,
            admission,
            book,
            maker_builders,
        } = context;
        let batch = self.submit_ordinary_perp_orders(
            batch,
            pretrade.context,
            accounts,
            admission,
            observer,
            |ex, gate, request| {
                ex.with_placement_account(request, gate, handler, book, |ex, gate, book| {
                    if matches!(
                        request.order.order_type,
                        crate::trading::PreparedType::Trigger { .. }
                    ) {
                        let oid = ex.store_perp_trigger(
                            request.user,
                            request.order,
                            request.builder,
                            pretrade.context.now,
                        )?;
                        return Ok(Placement {
                            oid,
                            client_id: request.order.client_id,
                            fills: vec![],
                            check_resting_priority: false,
                        });
                    }
                    let outcome = ex.execute_perp_limit(
                        request,
                        pretrade,
                        PerpExecutionContext {
                            accounts: &mut crate::perp_retry::PerpMakerAccounts {
                                admission: gate,
                                handler,
                                book,
                            },
                            mode: handler.mode_b9a,
                            maker_builders,
                        },
                        sink,
                        &mut report,
                    )?;
                    let result = match &outcome {
                        PerpInsertion::Ready(execution) => {
                            for (fill, settled) in &execution.sweep.fills {
                                ex.credit_perp_fill(gate.accounts, fill, &settled.applied, sink)?;
                            }
                            for removal in &execution.removals {
                                maker_builders.remove(&removal.order.oid);
                            }
                            for closing in &execution.stored {
                                maker_builders.remove(&closing.removal.removed.order.oid);
                            }
                            if let (PerpDisposition::Resting(_), Some(builder)) =
                                (&execution.disposition, request.builder)
                            {
                                maker_builders.insert(execution.entry.pending.oid, builder.clone());
                            }
                            execution.placement(ex)
                        }
                        PerpInsertion::Rejected { error, .. } => Err(*error),
                    };
                    orders.insert(request.index, outcome);
                    result
                })
            },
        )?;
        Ok(PerpBatchResult { batch, orders })
    }
}
