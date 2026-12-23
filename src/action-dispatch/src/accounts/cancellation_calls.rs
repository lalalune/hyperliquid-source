//! Ordered call boundaries for the two scheduled market visitors.
use super::{
    cancellation_inputs::{Orders, Slot},
    market_users::{MarketUsers, MarketValue},
    markets::Visit,
    scheduled::Destination,
};
use crate::schedule_cancel::Address;
use std::collections::BTreeSet;

#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub enum MarketCall {
    /// Perpetual 0x23ce3e0 or spot 0x23d0600.
    Cancel {
        book: Destination,
        market: usize,
        user: Address,
        id: u64,
        reason: u8,
    },
    /// Perpetual 0x2dcb040 or spot 0x2dcc500. Return handling is separate.
    AfterOrders {
        book: Destination,
        market: usize,
        user: Address,
    },
}

impl Destination {
    /// Supply a visit from this book and a resolver for the selected user's
    /// decoded collections and that market's slots. Resolve once before any
    /// cancellation can mutate the market. Misses have no trailing call.
    pub fn scheduled_market_calls<'a, 'b>(
        self,
        visit: Visit,
        book: &[MarketUsers<'a>],
        resolve: impl FnOnce(usize, &'a MarketValue) -> (&'b Orders, &'b [Slot]),
        mut emit: impl FnMut(MarketCall),
    ) {
        let Visit::Market(market, user, reason) = visit else {
            return;
        };
        let Some(value) = visit.market_user(book) else {
            return;
        };
        let (orders, slots) = resolve(market, value);
        let mut ids = BTreeSet::new();
        orders.candidates(slots, 1, |id| {
            ids.insert(id);
        });
        for id in ids {
            emit(MarketCall::Cancel {
                book: self,
                market,
                user,
                id,
                reason,
            });
        }
        emit(MarketCall::AfterOrders {
            book: self,
            market,
            user,
        });
    }
}
