//! Running totals per user, and the value of a token amount.
use crate::ledger::{amount_ntl, token_px, Books, Ledger, User};
use crate::names::UNCAPPED;
use crate::qtys::SignedNtl;
use indexmap::IndexMap;
use std::hint::black_box;

#[derive(Default)]
#[repr(C)]
pub struct Row {
    pub head: [u64; 2],
    pub gross: SignedNtl,
    pub net: SignedNtl,
    pub tail: [u64; 2],
    pub names: Vec<String>,
    pub inner: IndexMap<User, u64>,
}
/// Both layouts in one type: the short state has its totals at +0x968 and its books at +0x3ad8, the long one at +0x14d8 and +0x4648.
#[repr(C)]
pub struct State {
    _p0: [u64; 16],
    pub ledger: Ledger,
    pub rows: IndexMap<User, Row>,
    _p1: [u64; 357],
    pub other_rows: IndexMap<User, Row>,
    _p2: [u64; 1207],
    pub books: Books,
    _p3: [u64; 364],
    pub other_books: Books,
}
const _: [(); 0x80] = [(); std::mem::offset_of!(State, ledger)];
const _: [(); 0x968] = [(); std::mem::offset_of!(State, rows)];
const _: [(); 0x14d8] = [(); std::mem::offset_of!(State, other_rows)];
const _: [(); 0x3ad8] = [(); std::mem::offset_of!(State, books)];
const _: [(); 0x4648] = [(); std::mem::offset_of!(State, other_books)];

impl State {
    /// Add an amount to the user's totals (0x2a8a8e0 in the node, rebuilt in RE-004-i3908-b6-user-totals).
    #[inline(never)]
    pub(crate) fn accrue(&mut self, user: &User, amount: SignedNtl, net: Option<SignedNtl>) {
        let row = self.rows.entry(*user).or_default();
        row.gross += SignedNtl(amount.0 / 10_000);
        row.net += SignedNtl(net.map_or(amount.0, |n| n.0) / 10_000);
    }
}
#[inline(never)]
fn accrue_more(state: &mut State, user: &User, amount: SignedNtl, net: SignedNtl) {
    state.accrue(user, SignedNtl(1), None);
    state.accrue(user, amount, Some(net));
}

/// Value of a token amount: token 0 counts one hundredth, others need a price; all but token 1 and HYPE are capped.
#[inline]
pub(crate) fn token_ntl(ledger: &Ledger, books: &Books, token: usize, amount: u64) -> u64 {
    if token == 0 {
        return amount / 100;
    }
    let Some(px) = token_px(ledger, token, books) else { return 0 };
    let ntl = amount_ntl(amount, token, px, false, &ledger.meta).unwrap_or(0);
    if token == 1 || ledger.meta.token(token).name == UNCAPPED { ntl } else { ntl.min(10_000_000_000_000_000) }
}

// Further users of the map functions and of the valuation; they keep them out of line or generic (a build device).
#[inline(never)]
fn get(state: &State, user: &User) -> Option<u64> { state.rows.get(user).map(|row| row.head[0]) }
#[inline(never)]
fn contains(state: &State, user: &User) -> bool { state.rows.contains_key(user) }
#[inline(never)]
fn entry(state: &mut State, user: User) { state.rows.entry(user).or_default().head[1] = 1; }
#[inline(never)]
fn sent(state: &mut State, token: usize, user: User, amount: u64) {
    let ntl = SignedNtl::from_unsigned(token_ntl(&state.ledger, &state.books, token, amount));
    state.rows.entry(user).or_default().gross += SignedNtl(-(ntl.0 / 10_000));
}

#[inline(never)]
pub fn keep() {
    black_box(get as fn(&State, &User) -> _);
    black_box(contains as fn(&State, &User) -> _);
    black_box(entry as fn(&mut State, _));
    black_box(accrue_more as fn(&mut State, &User, _, _));
    black_box(sent as fn(&mut State, _, _, _));
}
