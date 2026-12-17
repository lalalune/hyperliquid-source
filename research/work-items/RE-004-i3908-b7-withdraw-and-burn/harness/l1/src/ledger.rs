#![forbid(unsafe_code)]
//! Spot ledger fields and call boundaries used by the running totals.

use std::hint::black_box;

use indexmap::IndexMap;

use crate::burn::{Balances, TotalsMap};

pub type User = [u8; 20];

/// Token row (0x158 B stride).
#[repr(C)]
pub struct TokenInfo {
    pub pad00: [u64; 6],           // +0x00
    pub name: String,              // +0x30
    pub sz_decimals: u8,           // +0x48
    pub wei_decimals: u8,          // +0x49
    pub pad4a: [u8; 0x158 - 0x4a], // +0x4a
}

#[repr(C)]
pub struct SpotMeta {
    pub spot_infos: Vec<[u64; 4]>,   // +0x00
    pub token_infos: Vec<TokenInfo>, // +0x18
}

impl SpotMeta {
    pub fn token(&self, token: usize) -> &TokenInfo {
        self.token_infos.get(token).unwrap()
    }
}

#[repr(C)]
pub struct Ledger {
    pub pad00: [u64; 2],
    pub meta: SpotMeta, // +0x10
    pub pad40: [u64; 102],
    pub balances: IndexMap<User, Balances>, // +0x370
    pub pad3b8: [u64; 47],
    pub burnt: TotalsMap, // +0x530
    pub pad558: [u64; 1],
}

#[repr(C)]
pub struct Books {
    pub words: [u64; 2],
}

/// Boundary for `0x3bfa910` (body not modelled).
#[inline(never)]
pub(crate) fn record(ledger: &mut Ledger, mut user: User, token: usize, kind: u32, amount: u64, c: u64) {
    black_box(&mut user);
    black_box((ledger as *mut _ as usize, token, kind, amount, c));
}

/// Boundary for `0x3bf4b00` (body not modelled).
#[inline(never)]
pub fn can_spend(ledger: &Ledger, mut user: User, token: usize, amount: u64) -> bool {
    black_box(&mut user);
    black_box((ledger as *const _ as usize, token, amount));
    black_box(true)
}

/// Boundary for `0x421b2e0` (body not modelled).
#[inline(never)]
pub fn token_name(token: usize, meta: &SpotMeta) -> String {
    black_box(meta as *const _ as usize);
    black_box(String::with_capacity(token))
}

/// Boundary for `0x3bf61d0` (body not modelled).
#[inline(never)]
pub fn token_px<'a>(ledger: &'a Ledger, token: usize, books: &'a Books) -> Option<&'a u64> {
    black_box((ledger as *const _ as usize, token));
    black_box(books.words.first())
}

/// Boundary for `0x434f790` (body not modelled).
#[inline(never)]
pub fn amount_ntl(amount: u64, token: usize, px: &u64, up: bool, meta: &SpotMeta) -> Option<u64> {
    black_box((amount, token, px, up, meta as *const _ as usize));
    black_box(Some(amount))
}

/// Take an amount from one user if the user can spend it.
pub(crate) fn spend(ledger: &mut Ledger, user: User, token: usize, amount: u64, c: u64) -> bool {
    if !can_spend(ledger, user, token, amount) {
        return false;
    }
    record(ledger, user, token, 1, amount, c);
    true
}

/// Move an amount between two users if the sender can spend it.
pub(crate) fn transfer(ledger: &mut Ledger, from: User, to: User, token: usize, amount: u64, c: u64) -> bool {
    if !can_spend(ledger, from, token, amount) {
        return false;
    }
    record(ledger, from, token, 1, amount, c);
    record(ledger, to, token, 0, amount, c);
    true
}

#[inline(never)]
pub fn anchor() {
    black_box(token_name as fn(usize, &SpotMeta) -> String);
    black_box(record as fn(&mut Ledger, User, usize, u32, u64, u64));
    black_box(can_spend as fn(&Ledger, User, usize, u64) -> bool);
    black_box(token_px as for<'a> fn(&'a Ledger, usize, &'a Books) -> Option<&'a u64>);
    black_box(amount_ntl as fn(u64, usize, &u64, bool, &SpotMeta) -> Option<u64>);
}
