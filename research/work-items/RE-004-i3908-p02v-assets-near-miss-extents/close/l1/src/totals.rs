#![forbid(unsafe_code)]
//! Per-user running totals of valued token transfers.

use std::hint::black_box;

use indexmap::IndexMap;

use crate::ledger::{amount_ntl, token_px, transfer, Books, Ledger, User};
use crate::names::UNCAPPED;
use crate::qtys::SignedNtl;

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
    pub ledger: Ledger,                  // +0x80
    pub rows: IndexMap<User, Row>,       // +0x968
    pub pad9b0: [u64; 357],
    pub other_rows: IndexMap<User, Row>, // +0x14d8
    pub pad1520: [u64; 1207],
    pub books: Books,                    // +0x3ad8
    pub pad3ae8: [u64; 364],
    pub other_books: Books,              // +0x4648
}

fn signed(value: u64) -> SignedNtl {
    SignedNtl::from_unsigned(value)
}

#[inline]
pub(crate) fn token_ntl(ledger: &Ledger, books: &Books, token: usize, amount: u64) -> u64 {
    if token == 0 {
        return amount / 100;
    }
    let Some(px) = token_px(ledger, token, books) else { return 0 };
    let ntl = amount_ntl(amount, token, px, false, &ledger.meta).unwrap_or(0);
    if token == 1 || ledger.meta.token(token).name == UNCAPPED {
        ntl
    } else {
        ntl.min(10_000_000_000_000_000)
    }
}

/// Target `0x54eeea0` (521 B).
#[inline(never)]
pub(crate) fn sent_54eeea0(state: &mut State, token: usize, user: User, amount: u64) {
    let ntl = signed(token_ntl(&state.ledger, &state.other_books, token, amount));
    state.other_rows.entry(user).or_default().gross += SignedNtl(-(ntl.0 / 10_000));
}

/// Target `0x54ef0b0` (521 B).
#[inline(never)]
pub(crate) fn sent_54ef0b0(state: &mut State, token: usize, user: User, amount: u64) {
    let ntl = signed(token_ntl(&state.ledger, &state.books, token, amount));
    state.rows.entry(user).or_default().gross += SignedNtl(-(ntl.0 / 10_000));
}

/// Target `0x54e5f90` (703 B).
#[inline(never)]
pub fn transfer_54e5f90(state: &mut State, from: User, to: User, token: usize, amount: u64, c: u64) -> bool {
    if amount == 0 {
        return true;
    }
    if !transfer(&mut state.ledger, from, to, token, amount, c) {
        return false;
    }
    sent_54eeea0(state, token, from, amount);
    let ntl = signed(token_ntl(&state.ledger, &state.other_books, token, amount));
    state.other_rows.entry(to).or_default().gross += SignedNtl(ntl.0 / 10_000);
    true
}

/// Target `0x54e6250` (703 B).
#[inline(never)]
pub fn transfer_54e6250(state: &mut State, from: User, to: User, token: usize, amount: u64, c: u64) -> bool {
    if amount == 0 {
        return true;
    }
    if !transfer(&mut state.ledger, from, to, token, amount, c) {
        return false;
    }
    sent_54ef0b0(state, token, from, amount);
    let ntl = signed(token_ntl(&state.ledger, &state.books, token, amount));
    state.rows.entry(to).or_default().gross += SignedNtl(ntl.0 / 10_000);
    true
}

#[inline(never)]
pub fn other_get(state: &State, user: &User) -> Option<u64> {
    state.rows.get(user).map(|row| row.head[0])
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
pub fn anchor() {
    black_box(other_get as fn(&State, &User) -> Option<u64>);
    black_box(other_contains as fn(&State, &User) -> bool);
    black_box(other_entry as fn(&mut State, User));
    black_box(sent_54eeea0 as fn(&mut State, usize, User, u64));
    black_box(sent_54ef0b0 as fn(&mut State, usize, User, u64));
    black_box(transfer_54e5f90 as fn(&mut State, User, User, usize, u64, u64) -> bool);
    black_box(transfer_54e6250 as fn(&mut State, User, User, usize, u64, u64) -> bool);
}
