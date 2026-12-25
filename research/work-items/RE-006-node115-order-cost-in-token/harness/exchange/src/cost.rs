//! The balance that the priority bid of an order batch requires, in the special token (HYPE).
use super::state::State;
use l1::error::Error;
use l1::qtys::{Ntl, Wei};

/// Rows are pairs of a spot pair number and a priority cost in the pair's quote token; `rate` is the bid in 1e-8.
#[inline(never)]
pub fn spot(state: &State, orders: &[(usize, Ntl)], rate: u32) -> Result<Wei, Error> {
    let token = state.token.ok_or(Error::NoToken)?;
    let total = state.spot_total(orders)?;
    state.in_token(total, token, rate)
}

/// The same for perpetual assets. Not equal to the node yet (0x2c2ebc0, 0x556daa0, 0x556df00).
#[inline(never)]
pub fn perp(state: &State, orders: &[(usize, Ntl)], rate: u32) -> Result<Wei, Error> {
    let token = state.token.ok_or(Error::NoToken)?;
    let total = state.perp_total(orders)?;
    state.in_token(total, token, rate)
}
