#![forbid(unsafe_code)]
//! Spot ledger fields and call boundaries used by the claim handlers.

use std::hint::black_box;

use node115_base::l1_map::L1Map;

use crate::error::Error;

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
    pub sz_decimals: u8,           // +0x48
    pub wei_decimals: u8,          // +0x49
    pub pad4a: [u8; 0x158 - 0x4a], // +0x4a
}

#[repr(C)]
pub struct SpotMeta {
    pub spot_infos: Vec<[u64; 4]>,   // +0x000
    pub token_infos: Vec<TokenInfo>, // +0x018
    pub pad30: [u64; 75],            // +0x030
    pub prices: L1Map<usize, u64>,   // +0x288 (RE-023-i3924-spot-meta-price-override)
}

impl SpotMeta {
    /// Boundary for the GOT slot 0x64e7168 (0x3c49360, body not modelled).
    #[inline(never)]
    pub fn usdc_wei_per_base_sz(&self, token: usize) -> u64 {
        black_box((self.token_infos.len(), token));
        black_box(0)
    }

    /// Same body as 0x3c48800 (RE-023-i3924-spot-meta-price-override), inlined here.
    #[inline]
    pub fn price(&self, token: usize) -> u64 {
        match self.prices.get(&token) {
            Some(&price) => price,
            None => self.usdc_wei_per_base_sz(token),
        }
    }
}

#[repr(C)]
pub struct Ledger {
    pub pad00: [u64; 2],
    pub meta: SpotMeta, // +0x10 (state +0x90)
    pub pad2b8: [u64; 83],
    pub balances: L1Map<User, L1Map<usize, u64>>, // +0x550 (state +0x5d0)
    pub pad570: [u64; 58],
}

#[repr(C)]
pub struct Books {
    pub words: [u64; 2],
}

/// Reward tracker (state +0x7d8 or +0x1348); its claim writer is 0x3c17fc0 (src/node115-fees/src/reward_claim.rs).
#[repr(C)]
pub struct Tracker(pub [u64; 50]);

/// Boundary for the GOT slot 0x64e7a18 (0x3c17fc0, modelled in src/node115-fees/src/reward_claim.rs).
#[inline(never)]
pub fn claim_rewards(tracker: &mut Tracker, mut user: User, meta: &SpotMeta) -> Result<Vec<(usize, u64)>, Error> {
    black_box(&mut user);
    black_box((&mut tracker.0, meta.token_infos.len()));
    if black_box(false) {
        return Err(Error::V170);
    }
    Ok(black_box(Vec::new()))
}

/// Boundary for 0x3bfa910 (body not modelled).
#[inline(never)]
pub(crate) fn record(ledger: &mut Ledger, mut user: User, token: usize, kind: u32, amount: u64, c: u64) {
    black_box(&mut user);
    black_box((ledger as *mut _ as usize, token, kind, amount, c));
}

/// Boundary for the GOT slot 0x64e78d0 (body not modelled).
#[inline(never)]
pub fn token_px<'a>(ledger: &Ledger, token: usize, books: &'a Books) -> Option<&'a u64> {
    black_box((ledger as *const _ as usize, token));
    black_box(books.words.first())
}

/// Boundary for the GOT slot 0x64e71b8 (body not modelled).
#[inline(never)]
pub fn amount_ntl(amount: u64, token: usize, px: &u64, up: bool, meta: &SpotMeta) -> Option<u64> {
    black_box((amount, token, px, up, meta as *const _ as usize));
    black_box(Some(amount))
}

#[inline(never)]
pub fn anchor() {
    black_box(record as fn(&mut Ledger, User, usize, u32, u64, u64));
    black_box(token_px as for<'a> fn(&'a Ledger, usize, &'a Books) -> Option<&'a u64>);
    black_box(amount_ntl as fn(u64, usize, &u64, bool, &SpotMeta) -> Option<u64>);
    black_box(claim_rewards as fn(&mut Tracker, User, &SpotMeta) -> Result<Vec<(usize, u64)>, Error>);
}
