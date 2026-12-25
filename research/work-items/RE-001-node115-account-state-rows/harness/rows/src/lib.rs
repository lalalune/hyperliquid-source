//! State of one account as the account-state reporter keeps it, and the walk over freshly built states.
#![forbid(unsafe_code)]
mod account;
mod state;

use account::{Amount, Funding, Leverage, Margin, MaxLeverage, Position};
use rayon::prelude::*;
use state::State;

pub type Address = [u8; 20];

/// Build the state of each account in parallel and keep those that differ from the previous row.
/// One instance per number of accounts: the node also has several callers of the compared functions, so none is inlined.
#[inline(never)]
fn changed<const N: usize>(users: &[Address; N], last: &mut Vec<(Address, State)>) {
    let fresh = users.par_iter().map(|user| (*user, build(user))).collect_vec_list();
    keep(fresh.into_iter().flatten(), last);
}

/// Generic over the iterator, so that its `next` is only resolved after monomorphization and stays a call.
#[inline(always)]
fn keep(rows: impl Iterator<Item = (Address, State)>, last: &mut Vec<(Address, State)>) {
    for (user, state) in rows {
        if last.last().is_none_or(|(_, old)| *old != state) {
            last.push((user, state.clone()));
        }
    }
}

pub fn run(users: &[Address; 4]) {
    let mut last = Vec::new();
    changed(users, &mut last);
    changed(&[users[0]], &mut last);
    changed(&[users[1], users[2]], &mut last);
    changed(&[users[1], users[2], users[3]], &mut last);
    std::hint::black_box(last);
}

#[inline(never)]
fn build(user: &Address) -> State {
    let a = Amount(f64::from(std::hint::black_box(user[0])));
    let margin = Margin { account_value: a, total_ntl_pos: a, total_raw_usd: a, total_margin_used: a };
    let leverage = if user[1] == 0 { Leverage::Cross { value: 1 } } else { Leverage::Isolated { value: 2, raw_usd: a } };
    let row = Position {
        coin: format!("{}", user[2]),
        szi: a,
        leverage,
        entry_px: (user[3] == 0).then_some(a),
        position_value: a,
        unrealized_pnl: a,
        return_on_equity: a,
        liquidation_px: (user[4] == 0).then_some(a),
        margin_used: a,
        max_leverage: MaxLeverage(user[5]),
        cum_funding: Funding { all_time: a, since_open: a, since_change: a },
    };
    State { margin: margin.clone(), cross_margin: margin, cross_maintenance: a, withdrawable: a, positions: vec![row], time: user.len() as u64 }
}
