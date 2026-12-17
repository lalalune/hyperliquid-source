//! Independently authored reconstruction of one node #115 `UserState`
//! notional reader (Linux x86-64 `hl-node` #115,
//! SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301).
//!
//! Units: the result is the signed 64-bit `Ntl` quantity of
//! `l1/src/qtys/impl_ntl.rs`; its decimal scale is not established here.
#![forbid(unsafe_code)]
#![allow(dead_code)]

use opaque::{AssetRow, Owner, Position, PositionSummary, SmallMap, UserState};
use std::collections::VecDeque;
use std::hint::black_box;

/// Sorted ring search over 72-byte `(asset, position)` pairs (node #115
/// `0x455cb20`). Kept out of line; it only reads memory.
#[inline(never)]
fn position_ring_search(ring: &VecDeque<(usize, Position)>, k: &usize) -> Result<usize, usize> {
    ring.binary_search_by(|(key, _)| key.cmp(k))
}

#[inline]
fn get_with<'a, K: Ord, V>(
    map: &'a SmallMap<K, V>,
    k: &K,
    search: fn(&VecDeque<(K, V)>, &K) -> Result<usize, usize>,
) -> Option<&'a V> {
    match map {
        SmallMap::Small(ring) => search(ring, k).ok().and_then(|idx| ring.get(idx)).map(|(_, v)| v),
        SmallMap::Large(tree) => tree.get(k),
    }
}

#[inline]
fn position_of(state: &UserState, asset: usize) -> Option<&Position> {
    get_with(&state.positions, &asset, position_ring_search)
}

/// `Ntl - Ntl`: on signed overflow the invariant reporter is called and the
/// saturated difference is used (`l1/src/qtys/impl_ntl.rs:70`).
#[inline]
fn ntl_sub(a: i64, b: i64) -> i64 {
    match a.checked_sub(b) {
        Some(v) => v,
        None => {
            opaque::report_invariant(0);
            a.saturating_sub(b)
        }
    }
}

/// Checked `u64 -> Ntl` conversion; panics above `i64::MAX`
/// (`l1/src/qtys/mod.rs:847`).
#[inline]
fn ntl_from(v: u64) -> i64 {
    i64::try_from(v).unwrap()
}

/// Node #115 `0x3beb700..0x3beb972` (626 B,
/// `l1/src/clearinghouse/user_state.rs:89`). With no asset: the user summary
/// notional minus its debit. With an asset: zero when the user holds no
/// position record in it, otherwise the per-position summary notional minus
/// its debit, using the row factor of `asset % 10000`.
#[inline(never)]
pub fn user_state_net_ntl(
    state: &UserState,
    asset: Option<usize>,
    mode: u8,
    option: u8,
    rows: &Vec<AssetRow>,
    owner: &Owner,
) -> i64 {
    let values = match asset {
        Some(asset) => position_of(state, asset).copied().map(|position| {
            let factor = rows[asset % 10_000].factor;
            match opaque::position_summary(position, factor, mode, option, owner) {
                PositionSummary::Present(v) => (v.ntl, v.debit),
                PositionSummary::Absent => unreachable!(),
            }
        }),
        None => {
            let s = opaque::user_summary(state, false, mode, option, rows, owner);
            Some((s.ntl, s.debit))
        }
    };
    match values {
        Some((ntl, debit)) => ntl_sub(ntl, ntl_from(debit)),
        None => 0,
    }
}

fn main() {
    black_box(user_state_net_ntl as fn(&UserState, Option<usize>, u8, u8, &Vec<AssetRow>, &Owner) -> i64);
}
