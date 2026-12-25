//! Other users of the balance map; they decide what stays a function of its own. Not reconstructed functions.
use crate::{
    spot::{Address, Spot},
    state::{Balance, SpotUser},
};
use std::{collections::BTreeMap, hint::black_box};

pub type Tree = BTreeMap<usize, Balance>;

#[inline(never)]
pub fn entries(rows: &Tree) -> u64 {
    rows.iter().fold(0, |sum, (token, balance)| sum ^ *token as u64 ^ balance.entry)
}
#[inline(never)]
pub fn keys(rows: &Tree) -> Vec<usize> {
    rows.iter().map(|(token, _)| *token).collect()
}
#[inline(never)]
pub fn write(user: &SpotUser, out: &mut Vec<u64>) {
    for (token, balance) in user.balances.iter() {
        out.extend([*token as u64, balance.total, balance.hold, balance.entry]);
    }
}
#[inline(never)]
pub fn add_user(spot: &mut Spot, user: Address) -> &mut SpotUser {
    spot.users.entry(user).or_default()
}
pub fn roots() {
    for f in [entries as *const (), keys as _, write as _, add_user as _] {
        black_box(f);
    }
}
