//! The sort once more in an inlined function, which the next crate also calls.
use sorts::{closes, notional, Order};
use state::{Address, State};

/// A crate that calls this makes its own small-sort code but reuses this crate's `driftsort_main`.
#[inline]
pub fn closing_last(orders: &mut [Order], state: &State, user: &Address) {
    orders.sort_by_key(|&Order { asset, price, side, size, .. }| {
        (closes(state, user, asset, size, side), notional(price, size))
    });
}

pub fn sorted(orders: &[Order], state: &State, user: &Address) -> Vec<Order> {
    let mut rows = orders.to_vec();
    closing_last(&mut rows, state, user);
    rows
}
