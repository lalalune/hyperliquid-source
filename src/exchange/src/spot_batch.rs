//! Ordinary spot groups at 0x231bad0 and 0x2703da0 on Linux #115.
//! RE-010-node115-exchange-spot-batch.
use crate::{
    builder_fees::OrderAccounts,
    orchestrator::Exchange,
    placement::PlacementBatch,
    placement_gate::PlacementObserver,
    spot_adjusted::SpotSettlement,
    spot_book_replies::SpotBookContext,
    spot_borrow::SpotBorrowRisk,
    spot_fill_events::SpotPlacement,
    spot_pretrade::SpotPretrade,
    spot_routing::SpotRouting,
    trading::{OrderContext, OrderError},
};
use action_dispatch::{
    account_preparation::Book,
    order_batch::Batch,
    selection::{Admission, HandlerContext},
};
use action_wire::user::orders::Builder;
use node115_assets::OverflowSink;
use std::collections::BTreeMap;

/// State shared by the rows of an ordinary or priority placement group.
pub struct SpotBatchContext<'a, 'state, B, R, T, S> {
    pub order: &'a OrderContext,
    pub admission: &'a mut Admission<'state>,
    pub handler: &'a mut HandlerContext,
    pub book: &'a mut B,
    pub maker_builders: &'a mut BTreeMap<u64, Builder>,
    pub priority_alo: bool,
    pub risk: &'a mut R,
    pub settlement: &'a mut T,
    pub borrow_sink: &'a mut S,
}

impl Exchange {
    /// Run dispatcher-checked single-book spot limits, including the final
    /// group priority debit. Observe settled events before account restoration.
    /// Two-book outcome orders require the paired scan at 0x22e85ba.
    pub fn execute_spot_batch<B: Book, R: SpotBorrowRisk, T: SpotSettlement<B>, S: OverflowSink>(
        &mut self,
        batch: &Batch,
        accounts: &OrderAccounts<'_>,
        context: SpotBatchContext<'_, '_, B, R, T, S>,
        observer: Option<&mut PlacementObserver<'_>>,
        sink: &mut impl OverflowSink,
        mut consume: impl FnMut(&mut Self, &mut Admission<'_>, usize, SpotPlacement),
    ) -> Result<PlacementBatch<OrderError>, OrderError> {
        let SpotBatchContext {
            order,
            admission,
            handler,
            book,
            maker_builders,
            priority_alo,
            risk,
            settlement,
            borrow_sink,
        } = context;
        self.submit_spot_orders(
            batch,
            order,
            accounts,
            admission,
            observer,
            |ex, gate, request| {
                let mode = handler.mode_b9a;
                ex.execute_spot_placement(
                    request,
                    gate,
                    SpotRouting {
                        handler,
                        book,
                        risk,
                        sink: borrow_sink,
                        // 0x270403f..0x2704057 construct the empty vector.
                        extra_present: true,
                    },
                    settlement,
                    |ex, gate, _, row, flag| match ex.execute_spot_book(
                        row,
                        gate,
                        SpotBookContext {
                            order,
                            mode,
                            flag,
                            priority_alo,
                            maker_builders,
                        },
                        sink,
                        |ex, gate, placement| consume(ex, gate, row.index, placement),
                        |_, _, _| {},
                    )? {
                        SpotPretrade::Executed(placement) => Ok(placement),
                        SpotPretrade::Paired { .. } => Err(OrderError::InvalidLayout),
                    },
                    |_, _, _| {},
                )
            },
        )
    }
}
