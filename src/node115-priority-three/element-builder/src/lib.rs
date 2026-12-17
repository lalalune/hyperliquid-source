#![no_std]
#![forbid(unsafe_code)]
//! Borrow-lend reserve configuration from node #115: the checks in `0x369f950..0x369ff0e`
//! and the insert-or-patch operation in `0x36a1330..0x36a1c1b`.
//!
//! Target SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
//! Offsets are within the 0xb0-byte map value, or within the patch where noted.

extern crate alloc;

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::vec::Vec;

/// Initial share index, 1.0 scaled by `10^14` (`0x36a1a45`).
pub const INDEX_SCALE: u64 = 100_000_000_000_000;

/// The callers refuse a supplied cap at or above this value (`0x28d789c`).
pub const CAP_LIMIT: u64 = u64::MAX / 20;

/// One side of the pool: `borrow_state` at `+0x40` or `supply_state` at `+0x60`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ShareState {
    pub total_shares: u64,
    pub mint_cap: u64,
    pub user_mint_cap: u64,
    pub index: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Reserve {
    /// `+0x00`, value at `+0x08`.
    pub ltv: Option<u64>,
    pub oracle_px: u64,
    /// `+0x18..+0x30`: pool cash, realized fee and pending fee.
    pub balances: [u64; 3],
    /// `+0x30`; zero means no bound.
    pub min_oracle_px: u64,
    /// `+0x38`; zero means no bound.
    pub max_oracle_px: u64,
    pub borrow_state: ShareState,
    pub supply_state: ShareState,
    /// `+0x80..+0xa0`.
    pub rate_curve: [u64; 4],
    /// `+0xa0..+0xac`, the packed clock.
    pub last_accrual: [u32; 3],
}

/// A patch field with three states, stored as tag 0, 1 or 2.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Change {
    #[default]
    Keep,
    Clear,
    Set(u64),
}

/// The 0xb0-byte argument of `0x36a1330`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ReservePatch {
    pub rate_curve: Option<[u64; 4]>,
    pub borrow_mint_cap: Option<u64>,
    pub supply_mint_cap: Option<u64>,
    pub borrow_user_mint_cap: Option<u64>,
    pub supply_user_mint_cap: Option<u64>,
    pub ltv: Change,
    pub min_oracle_px: Change,
    pub max_oracle_px: Change,
    /// Patch `+0x98`. Used only when the reserve is created.
    pub oracle_px: u64,
    /// Patch `+0xa0`. Used only when the reserve is created.
    pub now: [u32; 3],
}

/// The diagnostics built by `0x369f950`, in the order it builds them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Violation {
    /// "invalid config"
    Config {
        token: u64,
        is_quote_token: bool,
        has_ltv: bool,
        borrows_allowed: bool,
        user_borrows_allowed: bool,
        has_min_oracle_px: bool,
        has_max_oracle_px: bool,
    },
    /// "borrow_cap > supply_cap"
    BorrowCap { token: u64, borrow: u64, supply: u64 },
    /// "user_borrow_cap > user_supply_cap"
    UserBorrowCap { token: u64, borrow: u64, supply: u64 },
}

/// Byte `0x04` returned by `0x36a1330`. Its diagnostics are dropped there.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Rejected;

impl Reserve {
    /// `0x369f950`. Three shapes are accepted: token 0 without an LTV; a quote token with
    /// only a lower price bound; and any other token with an LTV, an upper price bound and
    /// no borrowing.
    pub fn violations(&self, token: u64, quote_tokens: &BTreeSet<u64>) -> Vec<Violation> {
        let is_quote_token = quote_tokens.contains(&token);
        let has_ltv = self.ltv.is_some();
        let (borrow, supply) = (&self.borrow_state, &self.supply_state);
        let borrows_allowed = borrow.mint_cap != 0;
        let user_borrows_allowed = borrow.user_mint_cap != 0;
        let has_min_oracle_px = self.min_oracle_px != 0;
        let has_max_oracle_px = self.max_oracle_px != 0;

        let valid = if has_ltv {
            !is_quote_token
                && !borrows_allowed
                && !user_borrows_allowed
                && !has_min_oracle_px
                && has_max_oracle_px
        } else {
            token == 0 || (is_quote_token && has_min_oracle_px && !has_max_oracle_px)
        };
        let mut found = Vec::new();
        if !valid {
            found.push(Violation::Config {
                token,
                is_quote_token,
                has_ltv,
                borrows_allowed,
                user_borrows_allowed,
                has_min_oracle_px,
                has_max_oracle_px,
            });
        }
        if borrow.mint_cap > supply.mint_cap {
            found.push(Violation::BorrowCap {
                token,
                borrow: borrow.mint_cap,
                supply: supply.mint_cap,
            });
        }
        if borrow.user_mint_cap > supply.user_mint_cap {
            found.push(Violation::UserBorrowCap {
                token,
                borrow: borrow.user_mint_cap,
                supply: supply.user_mint_cap,
            });
        }
        found
    }

    // 0x36a14cc..0x36a171b on the candidate, 0x36a17e7..0x36a1969 on the stored value.
    fn patch(&mut self, patch: &ReservePatch) {
        fn set(field: &mut u64, value: Option<u64>) {
            if let Some(value) = value {
                *field = value;
            }
        }
        fn bound(field: &mut u64, change: Change) {
            match change {
                Change::Keep => {}
                Change::Clear => *field = 0,
                Change::Set(value) => *field = value,
            }
        }
        if let Some(curve) = patch.rate_curve {
            self.rate_curve = curve;
        }
        match patch.ltv {
            Change::Keep => {}
            Change::Clear => self.ltv = None,
            Change::Set(value) => self.ltv = Some(value),
        }
        set(&mut self.borrow_state.mint_cap, patch.borrow_mint_cap);
        set(&mut self.supply_state.mint_cap, patch.supply_mint_cap);
        set(&mut self.borrow_state.user_mint_cap, patch.borrow_user_mint_cap);
        set(&mut self.supply_state.user_mint_cap, patch.supply_user_mint_cap);
        bound(&mut self.min_oracle_px, patch.min_oracle_px);
        bound(&mut self.max_oracle_px, patch.max_oracle_px);
    }
}

/// Stores made by the global-vote cap gate before the cleanup join.
/// The extra word is only written on the aggregate borrow failure path.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CapRejection {
    TagOnly,
    TagWithOne,
}

impl CapRejection {
    /// Apply only the observed writes. Untouched bytes have no inferred value.
    pub fn write_prefix(self, output: &mut [u8; 16]) {
        output[..8].copy_from_slice(&0x154_u64.to_le_bytes());
        if self == Self::TagWithOne {
            output[8..].copy_from_slice(&1_u64.to_le_bytes());
        }
    }
}

impl ReservePatch {
    /// Global-vote check at 0x28d789c, 0x539693e and 0x53a175e.
    /// Supply takes precedence over borrow, which takes precedence over either
    /// user cap. The upsert itself does not enforce this caller-side limit.
    pub fn check_caps(&self) -> Result<(), CapRejection> {
        let excessive = |cap: Option<u64>| cap.is_some_and(|value| value >= CAP_LIMIT);
        if excessive(self.supply_mint_cap) {
            return Err(CapRejection::TagOnly);
        }
        if excessive(self.borrow_mint_cap) {
            return Err(CapRejection::TagWithOne);
        }
        if excessive(self.supply_user_mint_cap) || excessive(self.borrow_user_mint_cap) {
            return Err(CapRejection::TagOnly);
        }
        Ok(())
    }

    pub fn caps_in_range(&self) -> bool {
        self.check_caps().is_ok()
    }

    /// The value for a new token (`0x36a19f2..0x36a1ac1`). Every field must be present.
    /// An LTV also requires an explicitly cleared lower bound: `Set(0)` is refused
    /// (`0x36a1469`), although the same bound is accepted when patching.
    fn create(&self) -> Option<Reserve> {
        let ltv = match (self.ltv, self.min_oracle_px) {
            (Change::Clear, _) => None,
            (Change::Set(value), Change::Clear) => Some(value),
            _ => return None,
        };
        let bound = |change| match change {
            Change::Keep => None,
            Change::Clear => Some(0),
            Change::Set(value) => Some(value),
        };
        let side = |mint_cap, user_mint_cap| ShareState {
            total_shares: 0,
            mint_cap,
            user_mint_cap,
            index: INDEX_SCALE,
        };
        Some(Reserve {
            ltv,
            oracle_px: self.oracle_px,
            balances: [0; 3],
            min_oracle_px: bound(self.min_oracle_px)?,
            max_oracle_px: bound(self.max_oracle_px)?,
            borrow_state: side(self.borrow_mint_cap?, self.borrow_user_mint_cap?),
            supply_state: side(self.supply_mint_cap?, self.supply_user_mint_cap?),
            rate_curve: self.rate_curve?,
            last_accrual: self.now,
        })
    }
}

/// `0x36a1330`: create the reserve for `token`, or patch the stored one. The candidate is
/// checked first, so a rejected patch leaves the map unchanged. Patching keeps the stored
/// price, balances, shares, indexes and clock.
pub fn upsert_reserve(
    reserves: &mut BTreeMap<u64, Reserve>,
    token: u64,
    quote_tokens: &BTreeSet<u64>,
    patch: &ReservePatch,
) -> Result<(), Rejected> {
    let candidate = match reserves.get(&token) {
        Some(stored) => {
            let mut candidate = *stored;
            candidate.patch(patch);
            candidate
        }
        None => patch.create().ok_or(Rejected)?,
    };
    if !candidate.violations(token, quote_tokens).is_empty() {
        return Err(Rejected);
    }
    reserves.insert(token, candidate);
    Ok(())
}
