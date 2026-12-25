#![forbid(unsafe_code)]
//! Spot ledger fields and call boundaries used by the running totals.

use std::hint::black_box;

use node115_base::l1_map::L1Map;

/// 20-byte account address; hashed as one 20-byte write (the node's hasher 0x4ef4560 has no length prefix).
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default)]
pub struct User(pub [u8; 20]);

impl std::hash::Hash for User {
    #[inline]
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        state.write(&self.0);
    }
}

/// Token row (0x158 B stride).
#[repr(C)]
pub struct TokenInfo {
    pub pad00: [u64; 6],           // +0x00
    pub name: String,              // +0x30
    pub pad48: [u8; 0x158 - 0x48], // +0x48
}

#[repr(C)]
pub struct SpotMeta {
    pub spot_infos: Vec<[u64; 4]>,   // +0x00
    pub token_infos: Vec<TokenInfo>, // +0x18
}


#[repr(C)]
pub struct Ledger {
    pub pad00: [u64; 2],
    pub meta: SpotMeta, // +0x10
    pub pad40: [u64; 162],
    pub balances: L1Map<User, L1Map<usize, u64>>, // +0x550 (state +0x5d0)
    pub pad570: [u64; 111],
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

/// Boundary for 0x3bfa910 with the price pointer as last argument (body not modelled).
#[inline(never)]
pub(crate) fn record_px(ledger: &mut Ledger, mut user: User, token: usize, kind: u32, amount: u64, px: Option<&u64>) {
    black_box(&mut user);
    black_box((ledger as *mut _ as usize, token, kind, amount, px));
}

/// Boundary for the GOT slot `0x64e5af8` (body not modelled).
#[inline(never)]
pub fn can_spend(ledger: &Ledger, mut user: User, token: usize, amount: u64) -> bool {
    black_box(&mut user);
    black_box((ledger as *const _ as usize, token, amount));
    black_box(true)
}

/// Boundary for the GOT slot `0x64e78d0` (body not modelled).
#[inline(never)]
pub fn token_px<'a>(ledger: &Ledger, token: usize, books: &'a Books) -> Option<&'a u64> {
    black_box((ledger as *const _ as usize, token));
    black_box(books.words.first())
}

/// Boundary for the GOT slot `0x64e71b8` (body not modelled).
#[inline(never)]
pub fn amount_ntl(amount: u64, token: usize, px: &u64, up: bool, meta: &SpotMeta) -> Option<u64> {
    black_box((amount, token, px, up, meta as *const _ as usize));
    black_box(Some(amount))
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
    black_box(record as fn(&mut Ledger, User, usize, u32, u64, u64));
    black_box(can_spend as fn(&Ledger, User, usize, u64) -> bool);
    black_box(token_px as for<'a> fn(&'a Ledger, usize, &'a Books) -> Option<&'a u64>);
    black_box(amount_ntl as fn(u64, usize, &u64, bool, &SpotMeta) -> Option<u64>);
}
