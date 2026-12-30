//! Independently authored clean-room reconstruction (MIT) of Linux x86-64
//! `hl-node` #115 `SpotClearinghouse` outcome payout collector + covering guard
//! at ELF VA `0x3bf4430..0x3bf48df` (`1,199 B`, component `risk`, `RE-007 #3916`).
#![allow(dead_code)]

use indexmap::IndexMap;
use rayon::prelude::*;
use support::{sat_add_warn, L1Map, OutcomeInfo, TokenInfo, User};

#[cfg(not(test))]
mod heap;

#[repr(u8)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum ErrCode {
    E0 = 0, E1 = 1, E2 = 2, E3 = 3,
    TokenMissing = 4,
    E5 = 5, E6 = 6, E7 = 7, E8 = 8, E9 = 9, E10 = 10, E11 = 11, E12 = 12,
    E13 = 13, E14 = 14, E15 = 15, E16 = 16, E17 = 17, E18 = 18, E19 = 19,
    E20 = 20, E21 = 21, E22 = 22, E23 = 23,
    OutcomeMissing = 0x18,
}

#[repr(C)]
pub struct UserLots {
    pub bal: L1Map<u64, u64>,
    pub rest: [u64; 2],
}

#[repr(C)]
pub struct SpotClearinghouse {
    pub pre0: [u8; 0xe8],
    pub tokens: IndexMap<u64, TokenInfo>,
    pub outcomes: IndexMap<u64, OutcomeInfo>,
    pub pad2: [u8; 0x370 - 0x130 - std::mem::size_of::<IndexMap<u64, OutcomeInfo>>()],
    pub users: IndexMap<User, UserLots>,
}

fn system_user(tok: u64) -> User {
    let b = tok.to_be_bytes();
    let mut u = [0u8; 20];
    u[0] = 0x32;
    u[12..20].copy_from_slice(&b);
    u
}

#[inline]
fn sum_payouts(payouts: &L1Map<User, (u64, u64)>) -> u64 {
    let mut total = 0u64;
    for (_, &(_, amt)) in payouts.iter() {
        total = sat_add_warn(total, amt);
    }
    total
}

impl SpotClearinghouse {
    #[inline]
    fn outcome(&self, k: u64) -> Result<&OutcomeInfo, ErrCode> {
        self.outcomes.get(&k).ok_or(ErrCode::OutcomeMissing)
    }

    #[inline]
    fn token(&self, k: u64) -> Result<&TokenInfo, ErrCode> {
        self.tokens.get(&k).ok_or(ErrCode::TokenMissing)
    }

    /// Call boundary standing in for node #115 `0x3bf4950` (424 B).
    #[inline(never)]
    pub fn check_available_wei(&self, user: User, tok: u64, total: u64) -> Result<(u64, u64), ErrCode> {
        if std::hint::black_box(total) == u64::MAX {
            panic!("unwind edge");
        }
        std::hint::black_box((self as *const _, user, tok));
        if std::hint::black_box(false) {
            return Err(ErrCode::TokenMissing);
        }
        Ok((0, 0))
    }

    /// Node #115 `0x3bf4430..0x3bf48df` (1,199 B): resolve the outcome descriptor
    /// and both token descriptors, collect per-user payout pairs in parallel via
    /// `L1Map::from_par_iter` (excluding the quote-token `0x32` system address),
    /// sum the second word with saturating overflow logging, and verify the
    /// payout-token `0x32` system address covers `total`.
    #[inline(never)]
    pub fn collect_payouts(&self, outcome: u64, token: u64) -> Result<L1Map<User, (u64, u64)>, ErrCode> {
        let info = self.outcome(outcome)?;
        let t1 = self.token(info.quote_token)?;
        let t2 = self.token(token)?;
        let tok1 = t1.tok;
        let tok2 = t2.tok;
        let sys1 = system_user(tok1);
        let sys2 = system_user(tok2);
        let f = |(user, lots): (&User, &UserLots)| {
            if *user == sys1 {
                return None;
            }
            let _ = (lots, tok1, tok2);
            Some((*user, (tok1, tok2)))
        };
        let payouts: L1Map<User, (u64, u64)> = self.users.par_iter().filter_map(&f).collect();
        let total = sum_payouts(&payouts);
        self.check_available_wei(sys2, tok2, total)?;
        Ok(payouts)
    }
}

/// Call-graph context, not a window: a second user of `outcomes` and `tokens`
/// keeps `IndexMap::hash` (`0x47172c0`) and `IndexMapCore::get_index_of`
/// (`0x3ed2b10` / `0x3ed2280`) out of line while `IndexMap::get` inlines.
#[inline(never)]
fn other_entry(s: &mut SpotClearinghouse, a: u64, b: u64) -> (bool, bool) {
    (
        matches!(s.outcomes.entry(a), indexmap::map::Entry::Occupied(_)),
        matches!(s.tokens.entry(b), indexmap::map::Entry::Occupied(_)),
    )
}

fn main() {
    let f: fn(&SpotClearinghouse, u64, u64) -> Result<L1Map<User, (u64, u64)>, ErrCode> =
        SpotClearinghouse::collect_payouts;
    std::hint::black_box(f);
    std::hint::black_box(other_entry as *const ());
}
