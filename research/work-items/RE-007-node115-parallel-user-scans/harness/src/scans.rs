//! The two scans over all users.
use crate::reader::perp_row;
use indexmap::IndexMap;
use ledger::*;
use rayon::prelude::*;
use std::collections::BTreeSet;

/// Address of all one bits: never listed.
const NO_USER: User = User([0xff; 20]);

/// Users that hold more than `floor` of a token, with the amount above it. Staked amounts stand for the native token.
#[inline(never)]
pub fn holders(users: &IndexMap<User, SpotState>, excluded: &BTreeSet<User>, token: u64, native: Option<u64>, chain: &Chain, floor: u64) -> Vec<(User, u64)> {
    let row = |user: &User, state: &SpotState| -> Option<(User, u64)> {
        if excluded.contains(user) { return None; }
        let balance = if Some(token) == native { chain.staking.delegated_wei(*user) } else { state.balances.get(token).map_or(0, |x| x.total) };
        let above = balance.saturating_sub(floor);
        if above == 0 || *user == NO_USER { return None; }
        Some((*user, above))
    };
    users.par_iter().filter_map(|(user, state)| row(user, state)).collect()
}

pub struct Filter { pub users: BTreeSet<User>, pub all: bool }

#[inline]
fn scan<V: Sync, R: Send>(users: &IndexMap<User, V>, read: impl Fn(User, &V) -> Option<R> + Sync) -> Vec<(User, R)> {
    users.par_iter().filter_map(|(user, state)| read(*user, state).map(|row| (*user, row))).collect()
}
/// One row per wanted user for which the reader has a result.
#[inline(never)]
pub fn perp_rows(users: &IndexMap<User, PerpState>, wanted: Filter, time: Time, a: &u64, b: &u64) -> Vec<(User, Row)> {
    scan(users, |user, state| {
        let key = user;
        if !(wanted.all || wanted.users.contains(&key)) { return None; }
        perp_row(state, time, user, a, &state.positions, b)
    })
}
