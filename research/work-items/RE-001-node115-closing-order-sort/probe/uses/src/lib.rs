//! A second crate with the sort of `shared`.
use sorts::Order;
use state::{Address, State};

pub fn marked(orders: &[Order], state: &State, user: &Address) -> Vec<Order> {
    let mut rows: Vec<Order> = orders.iter().copied().filter(|o| o.word != 0).collect();
    shared::closing_last(&mut rows, state, user);
    rows
}
