//! Ordered call boundaries for the two scheduled market visitors.
use super::{
    cancellation_inputs::{Orders, Slot},
    market_users::{MarketUsers, MarketValue},
    markets::Visit,
    scheduled::Destination,
};
use crate::schedule_cancel::Address;
use std::collections::{BTreeMap, BTreeSet, VecDeque};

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
        for id in snapshot(orders, slots) {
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

fn snapshot(orders: &Orders, slots: &[Slot]) -> BTreeSet<u64> {
    let mut ids = BTreeSet::new();
    orders.candidates(slots, 1, |id| {
        ids.insert(id);
    });
    ids
}

/// Decoded index at market +0xe8. Deque keys must be strictly increasing.
pub enum OrderIndex {
    Deque(VecDeque<(Address, Orders)>),
    Tree(BTreeMap<Address, Orders>),
}

#[inline(never)]
fn position(rows: &VecDeque<(Address, Orders)>, key: &Address) -> Result<usize, usize> {
    rows.binary_search_by(|(user, _)| user.cmp(key))
}

impl OrderIndex {
    pub fn get(&self, key: &Address) -> Option<&Orders> {
        match self {
            Self::Tree(rows) => rows.get(key),
            Self::Deque(rows) => rows.get(position(rows, key).ok()?).map(|row| &row.1),
        }
    }

    /// Both tree exits test the remaining length, including a missing key.
    pub fn remove(&mut self, key: &Address) -> Option<Orders> {
        match self {
            Self::Deque(rows) => {
                let i = position(rows, key).ok()?;
                rows.remove(i).map(|row| row.1)
            }
            Self::Tree(rows) => {
                let result = rows.remove(key);
                if rows.len() < 32 {
                    *self = Self::Deque(std::mem::take(rows).into_iter().collect());
                }
                result
            }
        }
    }
}

impl Destination {
    /// Apply a scheduled visit to a decoded book. The per-order handler can
    /// change this market's index. Cleanup receives only a present value
    /// from the fresh lookup after the last handler returns.
    pub fn cancel_market_orders(
        self,
        visit: Visit,
        book: &mut [OrderIndex],
        slots: &[Slot],
        mut cancel: impl FnMut(MarketCall, &mut OrderIndex),
        cleanup: impl FnOnce(Destination, Orders),
    ) {
        let Visit::Market(market, user, reason) = visit else {
            return;
        };
        let Some(index) = book.get_mut(market) else {
            return;
        };
        let Some(orders) = index.get(&user) else {
            return;
        };
        for id in snapshot(orders, slots) {
            cancel(
                MarketCall::Cancel {
                    book: self,
                    market,
                    user,
                    id,
                    reason,
                },
                index,
            );
        }
        if let Some(removed) = index.remove(&user) {
            cleanup(self, removed);
        }
    }
}
