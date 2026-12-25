//! Interfaces of the callees; bodies are stand-ins.
use super::reserve::{Reserve, Reserves, Time};
use super::user_state::{Clearinghouse, Inner, Op, Opts, State, UserBole};
use crate::Address;
use bv_qtys::{MathError, Units};
use std::hint::black_box;
use std::panic::Location;
#[inline(never)]
#[track_caller]
pub fn equity(r: &Reserve) -> Result<u64, MathError> {
    black_box((r, Location::caller()));
    black_box(Err(MathError::E0))
}
#[inline(never)]
pub fn direction(
    a: &UserBole,
    b: &UserBole,
    eq: u64,
    token: u64,
    borrow: bool,
    reduce: bool,
    r: &Reserve,
) -> Result<(), MathError> {
    black_box((a, b, eq, token, borrow, reduce, r));
    black_box(Err(MathError::E0))
}
#[inline(never)]
pub fn accrue(r: &mut Reserve, time: &Time, rate: u64) {
    black_box((r, time, rate));
    if black_box(rate) > 99 {
        panic!("stand-in");
    }
}
#[inline(never)]
pub fn user_bole(state: &State, address: &Address) -> &'static UserBole {
    black_box((state, address));
    black_box(None).unwrap()
}
#[inline(never)]
pub fn hold_ok(ch: &Clearinghouse, address: &Address, token: u64, amount: Units) -> bool {
    black_box((ch, address, token, amount));
    if black_box(token) > 99 {
        panic!("stand-in");
    }
    black_box(true)
}
#[inline(never)]
pub(crate) fn max_amount(
    user: &UserBole,
    token: u64,
    op: Op,
    opts: &Opts,
    inner: &Inner,
    reserves: &Reserves,
) -> Result<Units, MathError> {
    black_box((user, token, op, opts, inner, reserves));
    if black_box(token) > 99 {
        panic!("stand-in");
    }
    black_box(Err(MathError::E0))
}
