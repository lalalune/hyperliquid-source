#![forbid(unsafe_code)]
//! Per-user debit that follows a ledger call.

use std::hint::black_box;

use indexmap::IndexMap;

use crate::qty::SignedNtl;

pub type User = [u8; 20];

#[derive(Default)]
#[repr(C)]
pub struct Row {
    pub head: [u64; 2],
    pub gross: SignedNtl, // +0x10
    pub net: SignedNtl,   // +0x18
    pub tail: [u64; 2],
    pub names: Vec<String>,
    pub inner: IndexMap<User, u64>,
}

#[repr(C)]
pub struct State {
    pub pad00: [u64; 16],
    pub ledger: [u64; 285],          // +0x80
    pub rows: IndexMap<User, Row>,   // +0x968
}

/// Local boundary for `0x3bfa910` (body not modelled).
#[inline(never)]
pub(crate) fn record(ledger: &mut [u64; 285], mut user: User, a: usize, kind: u32, b: u64, c: u64) {
    black_box(&mut user);
    black_box((ledger as *mut _ as usize, a, kind, b, c));
}

fn signed(value: u64) -> SignedNtl {
    SignedNtl(i64::try_from(value).unwrap())
}

/// Target `0x2a83960` (379 B).
#[inline(never)]
pub fn debit_2a83960(state: &mut State, user: User, a: usize, b: u64, c: u64, ntl: u64) {
    record(&mut state.ledger, user, a, 0, b, c);
    let ntl = signed(ntl);
    state.rows.entry(user).or_default().net += SignedNtl(-(ntl.0 / 10_000));
}

/// Target `0x2a8a8e0` (393 B).
#[inline(never)]
pub fn accrue_2a8a8e0(state: &mut State, user: User, amount: i64, net: Option<i64>) {
    let row = state.rows.entry(user).or_default();
    row.gross += SignedNtl(amount / 10_000);
    row.net += SignedNtl(net.unwrap_or(amount) / 10_000);
}

#[inline(never)]
pub fn other_get(state: &State, user: &User) -> Option<u64> {
    state.rows.get(user).map(|row| row.head[0])
}

#[inline(never)]
pub fn other_get_mut(state: &mut State, user: &User) {
    if let Some(row) = state.rows.get_mut(user) {
        row.tail[0] = 0;
    }
}

#[inline(never)]
pub fn other_contains(state: &State, user: &User) -> bool {
    state.rows.contains_key(user)
}

#[inline(never)]
pub fn other_entry(state: &mut State, user: User) {
    state.rows.entry(user).or_default().head[1] = 1;
}

#[inline(never)]
pub fn other_entry2(state: &mut State, user: User, value: u64) {
    state.rows.entry(user).or_default().head[0] += value;
}

#[inline(never)]
pub fn anchor() {
    black_box(other_entry2 as fn(&mut State, User, u64));
    black_box(record as fn(&mut [u64; 285], User, usize, u32, u64, u64));
    black_box(debit_2a83960 as fn(&mut State, User, usize, u64, u64, u64));
    black_box(accrue_2a8a8e0 as fn(&mut State, User, i64, Option<i64>));
    black_box(other_get as fn(&State, &User) -> Option<u64>);
    black_box(other_get_mut as fn(&mut State, &User));
    black_box(other_contains as fn(&State, &User) -> bool);
    black_box(other_entry as fn(&mut State, User));
}
