#![forbid(unsafe_code)]
//! Per-user admission gate in front of the running totals (model of 0x433d390 / 0x433d550).

use crate::perm::{Limits, State};
use std::hint::black_box;

use crate::err::L1Err;
use crate::volume::{Totals, User};

/// Call boundary, GOT slot 0x64e5078 in the target; the body is a stand-in, not a claim.
#[inline(never)]
pub fn balance(state: &State, addr: User) -> u64 {
    black_box(state.index) ^ addr[3] as u64
}

/// Target 0x433d390, 440 B: gate, then admit a user already in the totals map or while the
/// map holds fewer than limits.max_users users; error 0x19a otherwise.
#[inline(never)]
pub fn check_new_user(totals: &Totals, state: &State, user: User, limits: &Limits) -> Result<(), L1Err> {
    state.gate(user)?;
    if totals.users.contains_key(&user) || totals.users.len() < limits.max_users {
        Ok(())
    } else {
        Err(L1Err::TooManyUsers)
    }
}

/// Target 0x433d550, 403 B: gate, then reject with 0x34 an amount above the smaller of the
/// user total and the balance of the system address; a user with no total has 0.
#[inline(never)]
pub fn check_amount(totals: &Totals, state: &State, user: User, amount: u64) -> Result<(), L1Err> {
    state.gate(user)?;
    let addr = crate::perm::system_addr(state.index);
    let limit = balance(state, addr);
    let have = totals.users.get(&user).map_or(0, |v| limit.min(v.0));
    if amount > have { Err(L1Err::UserLimit) } else { Ok(()) }
}

#[inline(never)]
pub fn anchor() {
    black_box(check_new_user as fn(&Totals, &State, User, &Limits) -> Result<(), L1Err>);
    black_box(check_amount as fn(&Totals, &State, User, u64) -> Result<(), L1Err>);
}
