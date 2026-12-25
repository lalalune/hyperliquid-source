//! Scan over all users for the holders of one token.
use indexmap::IndexMap;
use ledger::*;
use rayon::prelude::*;
use std::collections::BTreeSet;

/// Address of all one bits: never listed.
const NO_USER: User = User([0xff; 20]);

#[inline(never)]
pub fn holders(users: &IndexMap<User, SpotState>, excluded: &BTreeSet<User>, token: u64, native: Option<u64>, chain: &Chain, floor: u64) -> Vec<(User, u64)> {
    let row = |user: &User, state: &SpotState| -> Option<(User, u64)> {
        if excluded.contains(user) {
            return None;
        }
        let balance = if Some(token) == native { chain.staking.delegated_wei(*user) } else { state.total(token) };
        let above = balance.saturating_sub(floor);
        if above == 0 || *user == NO_USER {
            return None;
        }
        Some((*user, above))
    };
    users.par_iter().filter_map(|(user, state)| row(user, state)).collect()
}
