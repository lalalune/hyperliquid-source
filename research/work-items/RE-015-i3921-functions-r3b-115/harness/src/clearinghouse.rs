//! Clearinghouse state of one user on one venue (0x2b91f90).
use crate::defaults::ACCOUNT;
use l1::margin::*;
use l1::*;
use std::collections::VecDeque;
use std::hint::black_box;

pub struct AssetPosition {
    pub leverage: (u64, u64, u64, u64),
    pub words: [u64; 14],
}

pub struct ClearinghouseState {
    pub margin: Margin,
    pub cross: Margin,
    pub cross_maintenance: f64,
    pub withdrawable: f64,
    pub positions: Vec<AssetPosition>,
    pub time: u64,
}

pub struct Margin {
    pub account_value: f64,
    pub notional: f64,
    pub raw_usd: f64,
    pub used: f64,
}

type Cache = L1Map<u64, u64>;

/// Stand-in for the row closure 0x2c7fd80.
#[inline(never)]
fn position(asset: u64, p: &Position, when: &When, cache: &mut Cache, venue: &Venue, user: &Address) -> Option<AssetPosition> {
    if p.size == 0 {
        return None;
    }
    black_box((when as *const _, cache, venue as *const _, user as *const _));
    Some(AssetPosition { leverage: (asset, 0, 0, 0), words: black_box([0; 14]) })
}

/// Not a hint to inline: the iterator then keeps a stack slot of its own in the caller.
fn positions<'a>(account: &'a Account, when: &'a When, cache: &'a mut Cache, venue: &'a Venue, user: &'a Address) -> impl Iterator<Item = AssetPosition> + 'a {
    account.positions.iter().filter_map(move |(asset, p)| position(*asset, p, when, cache, venue, user))
}

#[inline]
fn margin(t: &Totals) -> Margin {
    Margin { used: l1_amount(t.required), account_value: l1_usd(t.value), notional: l1_amount(t.notional), raw_usd: l1_usd(t.balance) }
}

#[inline(never)]
pub fn clearinghouse_state(user: &Address, venue: &Venue, when: &When, account: Option<&Account>) -> ClearinghouseState {
    let account = match account {
        Some(account) => account,
        None => { let k = *user; venue.accounts.get(&k).unwrap_or(&ACCOUNT) }
    };
    let all = account.totals(true, Requirement::Initial, &venue.oracle, venue);
    let cross = account.totals(false, Requirement::Initial, &venue.oracle, venue);
    let maintenance = account.totals(false, Requirement::Maintenance, &venue.oracle, venue);
    let withdrawable = { let k = *user; venue.withdrawable(&k) };
    let time = match when {
        When::Live(exchange) => exchange.time,
        When::At(time) => *time,
    };
    let mut cache = L1Map::Small(VecDeque::new());
    ClearinghouseState {
        margin: margin(&all),
        cross: margin(&cross),
        cross_maintenance: l1_amount(maintenance.required),
        withdrawable: l1_usd(withdrawable),
        positions: positions(account, when, &mut cache, venue, user).collect(),
        time: time_millis(time),
    }
}

/// Second user of the collector and of the maps.
#[inline(never)]
pub fn keep(user: &Address, venue: &Venue, when: &When) -> usize {
    let Some(a) = venue.accounts.get(user) else { return 0 };
    let mut cache = L1Map::Small(VecDeque::new());
    positions(a, when, &mut cache, venue, user).collect::<Vec<_>>().len()
}

/// Keeps the tree walk of a consumed map out of line, as in the node (0x24465c0).
#[inline(never)]
pub fn drain(map: std::collections::BTreeMap<u64, u64>) -> u64 {
    map.into_iter().fold(0, |a, (_, v)| a ^ v)
}
