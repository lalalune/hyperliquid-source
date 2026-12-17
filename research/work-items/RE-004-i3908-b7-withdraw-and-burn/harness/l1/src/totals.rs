#![forbid(unsafe_code)]
//! Per-user running totals of valued token transfers.

use std::hint::black_box;

use indexmap::IndexMap;

use crate::ledger::{amount_ntl, token_px, transfer, Books, Ledger, User};
use crate::names::UNCAPPED;
use crate::qty::SignedNtl;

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
    pub ledger: Ledger,            // +0x80
    pub pad5e0: [u64; 113],
    pub rows: IndexMap<User, Row>, // +0x968
    pub pad9b0: [u64; 1573],
    pub books: Books,              // +0x3ad8
}

fn signed(value: u64) -> SignedNtl {
    SignedNtl(i64::try_from(value).unwrap())
}

fn token_ntl(ledger: &Ledger, books: &Books, token: usize, amount: u64) -> u64 {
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

/// Target `0x2a8a8e0`, matched by `RE-004-i3908-b6-user-totals`.
#[inline(never)]
pub(crate) fn accrue(state: &mut State, user: User, amount: SignedNtl, net: Option<SignedNtl>) {
    let row = state.rows.entry(user).or_default();
    row.gross += SignedNtl(amount.0 / 10_000);
    row.net += SignedNtl(net.unwrap_or(amount).0 / 10_000);
}

/// Target `0x2bfd0c0` (663 B).
#[inline(never)]
pub fn transfer_2bfd0c0(state: &mut State, from: User, to: User, token: usize, amount: u64, c: u64) -> bool {
    if amount == 0 {
        return true;
    }
    if !transfer(&mut state.ledger, from, to, token, amount, c) {
        return false;
    }
    let ntl = signed(token_ntl(&state.ledger, &state.books, token, amount));
    accrue(state, from, SignedNtl(-ntl.0), Some(SignedNtl(0)));
    let ntl = signed(token_ntl(&state.ledger, &state.books, token, amount));
    accrue(state, to, ntl, Some(SignedNtl(0)));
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
    black_box(accrue as fn(&mut State, User, SignedNtl, Option<SignedNtl>));
    black_box(transfer_2bfd0c0 as fn(&mut State, User, User, usize, u64, u64) -> bool);
    black_box(other_get as fn(&State, &User) -> Option<u64>);
    black_box(other_contains as fn(&State, &User) -> bool);
    black_box(other_entry as fn(&mut State, User));
}
