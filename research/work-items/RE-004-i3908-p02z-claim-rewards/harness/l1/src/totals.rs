#![forbid(unsafe_code)]
//! Exchange state fields used by the claim handlers, and the valued-amount helper.

use std::hint::black_box;

use indexmap::IndexMap;

use crate::events::{Context, Log, Sink};
use crate::ledger::{amount_ntl, token_px, Books, Ledger, Tracker, User};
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
    pub context: Context,                // +0x0000
    pub pad70: [u64; 2],                 // +0x0070
    pub ledger: Ledger,                  // +0x0080
    pub log: Log,                        // +0x07c0
    pub tracker: Tracker,                // +0x07d8
    pub rows: IndexMap<User, Row>,       // +0x0968
    pub pad9b0: [u8; 0x1ea],             // +0x09b0
    pub kind: u8,                        // +0x0b9a
    pub sink: Sink,                      // +0x0b9b
    pub padbdb: [u8; 0x76d],             // +0x0bdb
    pub other_tracker: Tracker,          // +0x1348
    pub other_rows: IndexMap<User, Row>, // +0x14d8
    pub pad1520: [u8; 0x1ea],            // +0x1520
    pub other_kind: u8,                  // +0x170a
    pub pad170b: [u8; 0x23cd],           // +0x170b
    pub books: Books,                    // +0x3ad8
    pub pad3ae8: [u64; 364],             // +0x3ae8
    pub other_books: Books,              // +0x4648
}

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

/// Other users of the IndexMap hash (as in close/), so that the hash stays a shared out-of-line function as 0x4ef4560 is.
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
    black_box(token_ntl as fn(&Ledger, &Books, usize, u64) -> u64);
}
