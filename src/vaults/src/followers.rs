//! Binary-verified node #115 vault follower routines from `l1/src/vault/mod.rs`:
//! - `Vault::follower_equity_projection` (`0x44ab020..0x44ab49b`, 1,147 B)
//! - `Vault::follower_state_summary` (`0x44ac610..0x44acdb8`, 1,960 B; leader max distributable)
//!
//! Target binary: Linux x86-64 `hl-node` #115, SHA-256
//! `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

use std::collections::{BTreeMap, VecDeque};

use crate::lifecycle::aggregate_vault_equity;
use crate::{finite_clamp_i64, sat_sub_i64, Address, TINY_EPS};

/// Two-form follower map matching node #115's niche-discriminated enum at `vault + 0x50`:
/// sorted `VecDeque` when `[vault + 0x50] != i64::MIN`, `BTreeMap` otherwise.
#[derive(Clone, Debug, PartialEq)]
pub enum FollowerMap<V> {
    Small(VecDeque<(Address, V)>),
    Large(BTreeMap<Address, V>),
}

impl<V> FollowerMap<V> {
    /// Looks up `user` in either the sorted `VecDeque` (`0x45578e0`) or the `BTreeMap`.
    pub fn get(&self, user: &Address) -> Option<&V> {
        match self {
            Self::Small(entries) => entries
                .binary_search_by(|(key, _)| key.cmp(user))
                .ok()
                .and_then(|idx| entries.get(idx))
                .map(|(_, value)| value),
            Self::Large(map) => map.get(user),
        }
    }
}

/// Follower record fields read by node #115 follower queries.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct FollowerState {
    /// Follower's share fraction at offset `+0x00` of the 48-byte record.
    pub share: f64,
}

/// Reconstructs `Vault::follower_equity_projection` (`0x44ab020..0x44ab49b`).
///
/// - If `user` is not in `followers`, returns `(0, 0)` without calling `equity_of`.
/// - Otherwise computes the vault's equity via [`aggregate_vault_equity`] (the vault's
///   own address at `+0x8c` plus every child address when `vault_tag == 2`, with
///   saturating signed addition and overflow counting).
/// - Multiplies `follower.share * (equity as f64)`, maps non-finite products to `0`,
///   clamps/truncates to `i64`, and clamps negative values to `0`.
pub fn follower_equity_projection<E>(
    followers: &FollowerMap<FollowerState>,
    user: &Address,
    vault: Address,
    vault_tag: u32,
    child_vaults: &[Address],
    equity_of: E,
) -> (i64, usize)
where
    E: FnMut(Address) -> i64,
{
    let Some(follower) = followers.get(user) else {
        return (0, 0);
    };
    let (equity, overflows) = aggregate_vault_equity(vault, vault_tag, child_vaults, equity_of);
    let projected = finite_clamp_i64(follower.share * (equity as f64)).max(0);
    (projected, overflows)
}

/// Leader reserve numerator in `0x44ac610` (`0x459498`: `100.0`).
pub const LEADER_KEEP_NUMERATOR_USD: f64 = 100.0;

/// Maximum scaled `u64` accepted by `0x421e9d0` (`0x7fff_ffff_ffff_fffe`).
const MAX_SCALED_MICRO_USD: u128 = 0x7fff_ffff_ffff_fffe;
const MAX_DECIMAL_96: u128 = (1u128 << 96) - 1;
const MAX_DECIMAL_SCALE: i32 = 28;

/// Converts a finite non-negative `f64` to 10^-6 micro-units matching node #115's
/// `rust_decimal` `from_f64` (`0x5c43c60`) followed by `scale_decimal(Rounding::Always, 6)` (`0x421e9d0`).
fn decimal_micro_units_half_even(value: f64) -> Option<i64> {
    if !value.is_finite() {
        return None;
    }
    let raw = value.to_bits();
    let negative = (raw >> 63) != 0;
    let raw_exp = ((raw >> 52) & 0x7ff) as i32;
    let frac = raw & 0x000f_ffff_ffff_ffff;
    if raw_exp == 0 && frac == 0 {
        return Some(0);
    }
    let (mut mantissa, exp2) = if raw_exp == 0 {
        (u128::from(frac), -1074i32)
    } else {
        (u128::from(frac | (1u64 << 52)), raw_exp - 1075)
    };

    // Binary exponent -> base-10 mantissa and exponent (`0x5c43c60`).
    let mut exp10 = exp2;
    if exp2 > 0 {
        for _ in 0..exp2 {
            if (mantissa & (1u128 << 95)) != 0 {
                mantissa /= 5;
            } else {
                mantissa = (mantissa << 1) & MAX_DECIMAL_96;
                exp10 -= 1;
            }
        }
        if exp10 > 0 {
            for _ in 0..exp10 {
                mantissa = mantissa.checked_mul(10)?;
                if mantissa > MAX_DECIMAL_96 {
                    return None;
                }
            }
            exp10 = 0;
        }
    } else if exp2 < 0 {
        for _ in 0..(-exp2) {
            if (mantissa & 1) == 1 && mantissa <= MAX_DECIMAL_96 / 5 {
                mantissa *= 5;
            } else {
                mantissa >>= 1;
                exp10 += 1;
            }
        }
    }

    if exp10 < -MAX_DECIMAL_SCALE {
        let mut left = -(exp10 + MAX_DECIMAL_SCALE);
        let mut underflowed = false;
        while left > 0 {
            if mantissa < 10 {
                mantissa = 0;
                exp10 = 0;
                underflowed = true;
                break;
            }
            let rem = mantissa % 10;
            mantissa /= 10;
            if rem > 4 {
                mantissa += 1;
            }
            left -= 1;
        }
        if !underflowed {
            exp10 = -MAX_DECIMAL_SCALE;
        }
    }

    if exp10 < 0 {
        while exp10 < 0 {
            if mantissa >= (1u128 << 52) {
                let rem = mantissa % 10;
                mantissa /= 10;
                if rem > 4 {
                    mantissa += 1;
                }
                exp10 += 1;
                continue;
            }
            while exp10 < 0 && mantissa % 10 == 0 {
                mantissa /= 10;
                exp10 += 1;
            }
            break;
        }
    }

    if exp10 >= 0 {
        exp10 = 0;
    }
    if mantissa > MAX_DECIMAL_96 || -exp10 > MAX_DECIMAL_SCALE {
        return None;
    }
    let mut scale = (-exp10) as u8;

    // Multiply by 10^6 and round half-to-even (`0x421e9d0`, mode 2, digits 6).
    let (mut neg, mut s, mut m) = if mantissa == 0 {
        (false, 0u8, 0u128)
    } else {
        match mantissa.checked_mul(1_000_000) {
            Some(v) if v <= MAX_DECIMAL_96 => (negative, scale, v),
            _ => {
                let mut rem_digits = 6u8;
                while rem_digits > 0 && scale > 0 {
                    scale -= 1;
                    rem_digits -= 1;
                }
                let p = mantissa.checked_mul(10u128.pow(u32::from(rem_digits)))?;
                if p > MAX_DECIMAL_96 {
                    return None;
                }
                (negative, scale, p)
            }
        }
    };

    if s > 0 {
        let div = 10u128.pow(u32::from(s));
        let q = m / div;
        let r = m % div;
        let half = div / 2;
        m = if r > half || (r == half && (q & 1) == 1) {
            q + 1
        } else {
            q
        };
        s = 0;
        if m == 0 {
            neg = false;
        }
    }
    debug_assert_eq!(s, 0);
    if neg && m != 0 {
        return None;
    }
    if m > MAX_SCALED_MICRO_USD {
        return None;
    }
    Some(m as i64)
}

/// Output of [`follower_state_summary`] (`0x44ac610..0x44acdb8`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FollowerStateSummaryResult {
    pub max_distributable: u64,
    pub perps_called: bool,
    pub add_overflows: usize,
    pub sub_overflows: usize,
}

/// Reconstructs `Vault::follower_state_summary` (`0x44ac610..0x44acdb8`, leader max distributable).
///
/// - Computes vault `equity` via [`aggregate_vault_equity`] first (even if the leader is absent).
/// - Looks up `leader` in `followers`; if absent, returns `0` without querying `perps_account_value`.
/// - Otherwise computes `least = 100.0 / leader.share` (rejected if `share` is non-finite,
///   `< 1e-15`, or `least` is non-finite), converts `least` to micro-USD via the half-to-even
///   decimal pipeline (`0x5c43c60` + `0x421e9d0`), computes `spare = sat_sub(equity, keep).max(0)`,
///   and returns `spare.min(perps_account_value(vault).max(0) as u64)`.
pub fn follower_state_summary<E, P>(
    followers: &FollowerMap<FollowerState>,
    leader: &Address,
    vault: Address,
    vault_tag: u32,
    child_vaults: &[Address],
    equity_of: E,
    mut perps_account_value: P,
) -> FollowerStateSummaryResult
where
    E: FnMut(Address) -> i64,
    P: FnMut(Address) -> i64,
{
    let (equity, add_overflows) = aggregate_vault_equity(vault, vault_tag, child_vaults, equity_of);
    let Some(leader_state) = followers.get(leader) else {
        return FollowerStateSummaryResult {
            max_distributable: 0,
            perps_called: false,
            add_overflows,
            sub_overflows: 0,
        };
    };
    let mut sub_overflows = 0usize;
    let spare = if !leader_state.share.is_finite() || leader_state.share < TINY_EPS {
        0u64
    } else {
        let least = LEADER_KEEP_NUMERATOR_USD / leader_state.share;
        if !least.is_finite() {
            0u64
        } else if let Some(keep) = decimal_micro_units_half_even(least) {
            let (diff, ovf) = sat_sub_i64(equity, keep);
            if ovf {
                sub_overflows += 1;
            }
            diff.max(0) as u64
        } else {
            0u64
        }
    };
    let perp_cap = perps_account_value(vault).max(0) as u64;
    FollowerStateSummaryResult {
        max_distributable: spare.min(perp_cap),
        perps_called: true,
        add_overflows,
        sub_overflows,
    }
}
