//! Single-book placement through 0x22e9ff7 on Linux #115.
//! RE-010-node115-exchange-spot-book-replies.
use crate::{
    orchestrator::Exchange,
    outcome::OutcomeState,
    placement::PlacementRequest,
    spot_fill_events::SpotPlacement,
    spot_pretrade::SpotPretrade,
    spot_remainder::{SpotDisposition, SpotExecutionContext},
    trading::{OrderContext, OrderError},
};
use action_dispatch::selection::Admission;
use action_wire::user::orders::Builder;
use node115_assets::{OverflowSink, SpotAsset, Token};
use std::collections::BTreeMap;

/// Inactive words at +0x10..+0x20 can still contain the user's address
/// or previous stack values. The quote name is identified by token.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SpotBookReason {
    Market(u64),
    PostOnlyCross { bid_bits: u64, ask_bits: u64 },
    MinimumNotional { quote: Token, limit_bits: u64 },
}

impl TryFrom<OrderError> for SpotBookReason {
    type Error = OrderError;

    fn try_from(error: OrderError) -> Result<Self, OrderError> {
        Ok(match error {
            OrderError::Market { reason, .. } => Self::Market(reason),
            OrderError::PostOnlyCross {
                bid_bits, ask_bits, ..
            } => Self::PostOnlyCross { bid_bits, ask_bits },
            OrderError::MinimumNotional {
                quote, limit_bits, ..
            } => Self::MinimumNotional { quote, limit_bits },
            _ => return Err(error),
        })
    }
}

pub struct SpotBookContext<'a> {
    pub order: &'a OrderContext,
    pub mode: u8,
    pub flag: bool,
    pub priority_alo: bool,
    pub maker_builders: &'a mut BTreeMap<u64, Builder>,
}

impl Exchange {
    /// 0x22e9c23..0x22e9ff7. The observer sees the already processed
    /// records before external ID lookup, including on market rejection.
    /// A paired market returns the two scan inputs without running a book.
    pub fn execute_spot_book(
        &mut self,
        request: &PlacementRequest<'_, SpotAsset>,
        admission: &mut Admission<'_>,
        context: SpotBookContext<'_>,
        sink: &mut impl OverflowSink,
        observe: impl FnOnce(&mut Self, &mut Admission<'_>, SpotPlacement),
        diagnostic: impl FnOnce(&OutcomeState, &Admission<'_>, u32),
    ) -> Result<SpotPretrade, OrderError> {
        self.with_spot_book(
            request,
            admission,
            |ex, gate| {
                let result = ex.execute_spot_limit(
                    request,
                    context.order,
                    SpotExecutionContext {
                        accounts: gate.accounts,
                        mode: context.mode,
                        maker_builders: context.maker_builders,
                    },
                    context.priority_alo,
                    sink,
                );
                if let Ok(execution) = &result {
                    for removal in &execution.removals {
                        context.maker_builders.remove(&removal.order.oid);
                    }
                    if let (Ok(SpotDisposition::Resting(_)), Some(builder)) =
                        (&execution.disposition, request.builder)
                    {
                        context
                            .maker_builders
                            .insert(execution.pending.order.oid, builder.clone());
                    }
                }
                let mut placement =
                    ex.finish_spot_placement(request, gate.accounts, context.order.now, result)?;
                let events =
                    ex.settle_spot_events(gate.accounts, &mut placement, context.mode, sink)?;
                let reply = placement.reply.clone();
                observe(
                    ex,
                    gate,
                    SpotPlacement {
                        events,
                        ..placement
                    },
                );
                match reply {
                    Ok(placed) => Ok(placed),
                    Err(error) => Err(OrderError::SpotBook {
                        reason: SpotBookReason::try_from(error)?,
                        external: ex.external_spot(request.order.asset, gate.accounts)?,
                        flag: context.flag,
                    }),
                }
            },
            diagnostic,
        )
    }
}
