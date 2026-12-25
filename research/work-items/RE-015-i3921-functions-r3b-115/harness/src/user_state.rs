//! User part of the web data replies (0x2b807f0).
use chrono::NaiveDateTime;
use l1::*;
use crate::reserved::RESERVED;
use crate::defaults::NOBODY;
use crate::rows::row;

pub struct UserState {
    pub agent: Option<Address>,
    pub agent_valid_until: Option<u64>,
    pub cum_ledger: f64,
    pub server_time: u64,
    pub is_vault: bool,
    pub user: Address,
    pub quiet: bool,
    pub dex: Option<bool>,
    pub mode: Mode,
}

#[inline]
fn millis(t: NaiveDateTime) -> u64 {
    t.and_utc().timestamp_millis().max(0) as u64
}

#[inline]
fn mode(state: &Exchange, user: Address) -> Mode {
    let class = row(state, &user).class;
    if class.map(|_| state.plain).unwrap_or(state.closed) {
        return Mode::Off;
    }
    match class {
        None => Mode::Unified,
        Some(Class::Unset) => Mode::Unset,
        Some(Class::Off) => Mode::Off,
        Some(Class::Dex) => Mode::Dex,
        Some(Class::Portfolio) => Mode::Portfolio,
    }
}

#[inline]
fn dex(state: &Exchange, user: Address) -> Option<bool> {
    match mode(state, user) {
        Mode::Unset => None,
        Mode::Dex => Some(true),
        _ => Some(false),
    }
}

/// Local to its codegen unit: argument promotion then turns the reply slot into a plain pointer, as in the node.
#[inline(never)]
fn user_state(state: &Exchange, user: &Address) -> UserState {
    let key = if *user == Address::default() || *user == RESERVED { *NOBODY } else { *user };
    let time = state.time;
    let agent = state.agents.get(&{ key });
    let quiet = state.quiet.contains(&key);
    UserState {
        agent: agent.map(|a| a.address),
        agent_valid_until: agent.and_then(|a| a.valid_until).map(time_millis),
        cum_ledger: { let k = key; state.users.get(&k).map_or(0, |r| r.ledger) } as f64 / 100.0,
        server_time: millis(time),
        is_vault: { let k = key; state.vaults.contains(&k) },
        user: *user,
        quiet,
        dex: dex(state, key),
        mode: mode(state, key),
    }
}

pub fn user_part(state: &Exchange, user: &Address) -> UserState {
    user_state(state, user)
}
