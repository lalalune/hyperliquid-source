//! Ordinary spot success, rejection and deferred fill records at 0x23e88a0.
//! RE-010-node115-exchange-spot-fill-events, Linux node #115.
use crate::{
    clock::ExchangeTime,
    orchestrator::Exchange,
    placement::{Placement, PlacementRequest},
    spot_fill::SpotFill,
    spot_placement_events::SpotBookEvent,
    spot_remainder::{SpotDisposition, SpotExecution, SpotExecutionContext},
    spot_status::SpotOrderKind,
    trading::{OrderContext, OrderError},
    Address,
};
use action_dispatch::accounts::AccountState;
use action_wire::user::orders::Builder;
use node115_assets::{OverflowSink, Side, SpotAsset, Sz};
use std::collections::BTreeMap;

/// The 712-byte records at 0x22f0dc3, 0x22f0fdf and 0x22f122f
/// reference the same trade. Keep one payload per fill in the result.
#[derive(Debug, PartialEq)]
pub enum SpotExecutionEvent {
    Book(SpotBookEvent),
    Trade {
        fill: usize,
        flags: [bool; 2],
    },
    Participant {
        fill: usize,
        side: Side,
        price: u64,
    },
    /// 0x23e9b4c. Includes the empty case on successful placement.
    Collection {
        asset: SpotAsset,
        removals: BTreeMap<Address, Vec<u64>>,
    },
}

#[derive(Debug, PartialEq)]
pub struct SpotPlacement {
    pub reply: Result<Placement<SpotAsset>, OrderError>,
    pub fills: Vec<SpotFill>,
    pub events: Vec<SpotExecutionEvent>,
}

impl Exchange {
    /// One ordinary prepared limit with the default event context.
    /// The group collector consumes the reply separately from the events.
    pub fn place_spot_limit(
        &mut self,
        request: &PlacementRequest<'_, SpotAsset>,
        context: &OrderContext,
        execution: SpotExecutionContext<'_>,
        priority_alo: bool,
        sink: &mut impl OverflowSink,
    ) -> Result<SpotPlacement, OrderError> {
        let accounts = execution.accounts;
        let result = self.execute_spot_limit(
            request,
            context,
            SpotExecutionContext {
                accounts,
                mode: execution.mode,
                maker_builders: execution.maker_builders,
            },
            priority_alo,
            sink,
        );
        self.finish_spot_placement(request, accounts, context.now, result)
    }

    /// `place_spot_limit` that also keeps `maker_builders`, the builders of
    /// the resting orders, in step with the book.
    #[allow(clippy::too_many_arguments)]
    pub fn place_spot_order(
        &mut self,
        request: &PlacementRequest<'_, SpotAsset>,
        context: &OrderContext,
        accounts: &mut AccountState,
        maker_builders: &mut BTreeMap<u64, Builder>,
        mode: u8,
        priority_alo: bool,
        sink: &mut impl OverflowSink,
    ) -> Result<SpotPlacement, OrderError> {
        let execution = SpotExecutionContext {
            accounts: &mut *accounts,
            mode,
            maker_builders: &*maker_builders,
        };
        let result = self.execute_spot_limit(request, context, execution, priority_alo, sink);
        if let Ok(execution) = &result {
            for removal in &execution.removals {
                maker_builders.remove(&removal.order.oid);
            }
            if let (Ok(SpotDisposition::Resting(_)), Some(builder)) =
                (&execution.disposition, request.builder)
            {
                maker_builders.insert(execution.pending.order.oid, builder.clone());
            }
        }
        self.finish_spot_placement(request, accounts, context.now, result)
    }

    /// Complete the status path once for the corresponding book result.
    /// An exchange rejection consumes an ID here even after a late error.
    pub fn finish_spot_placement(
        &mut self,
        request: &PlacementRequest<'_, SpotAsset>,
        accounts: &AccountState,
        now: ExchangeTime,
        result: Result<SpotExecution, OrderError>,
    ) -> Result<SpotPlacement, OrderError> {
        use SpotBookEvent::{Level, Status, StatusEnd};
        use SpotExecutionEvent::{Book, Collection, Participant, Trade};

        let row = request.order;
        let mut events = Vec::new();
        let result = result.and_then(|execution| {
            let order = &execution.pending.order;
            if execution.pending.asset != row.asset
                || order.user != request.user
                || order.side != row.side
                || order.limit_px.0 != row.price
                || order.sz.0 != row.lots
                || order.cloid != row.client_id
            {
                return Err(OrderError::InvalidLayout);
            }
            let sweep = execution.sweep;
            events.extend(sweep.progress.changes.into_iter().map(|r| Book(Level(r))));
            for removed in execution.removals {
                events.push(Book(Level(removed.level_change())));
                events.push(Book(Status(self.spot_removal_status(
                    accounts,
                    &removed,
                    SpotOrderKind::Limit,
                )?)));
            }
            let disposition = execution.disposition?;
            let rest = matches!(disposition, SpotDisposition::Resting(_));
            match disposition {
                SpotDisposition::Resting(change) => events.push(Book(Level(change))),
                SpotDisposition::Closed { unfilled } => {
                    events.push(Book(Status(self.spot_request_status(
                        request, accounts, now, order.oid, unfilled, 1,
                    )?)));
                }
            }
            Ok((order.oid, rest, sweep.fills, sweep.progress.removals))
        });
        let (oid, code, reply, fills, removals) = match result {
            Ok((oid, rest, fills, removals)) => {
                for (fill, trade) in fills.iter().enumerate() {
                    // At 0x22f0b21 both context selectors are zero.
                    events.push(Trade {
                        fill,
                        flags: [false, true],
                    });
                    for side in [Side::Bid, Side::Ask] {
                        events.push(Participant {
                            fill,
                            side,
                            price: trade.price,
                        });
                    }
                }
                let reply = Placement {
                    oid,
                    client_id: row.client_id,
                    fills: fills.iter().map(|f| f.placement).collect(),
                    check_resting_priority: rest,
                };
                (oid, 0, Ok(reply), fills, Some(removals))
            }
            Err(error) => {
                let (oid, code) = self.spot_rejection(error)?;
                (oid, code, Err(error), Vec::new(), None)
            }
        };
        // 0x23e98c8 describes the original request even on a partial close.
        events.push(Book(Status(self.spot_request_status(
            request,
            accounts,
            now,
            oid,
            Sz(row.lots),
            code,
        )?)));
        events.push(Book(StatusEnd));
        if let Some(removals) = removals {
            events.push(Collection {
                asset: row.asset,
                removals,
            });
        }
        Ok(SpotPlacement {
            reply,
            fills,
            events,
        })
    }
}
