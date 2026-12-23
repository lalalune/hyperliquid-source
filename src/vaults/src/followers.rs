//! Binary-verified node #115 vault follower routines from `l1/src/vault/mod.rs`:
//! - `Vault::follower_equity_projection` (`0x44ab020..0x44ab49b`, 1,147 B)
//! - `Vault::follower_state_summary` (`0x44ac610..0x44acdb8`, 1,960 B; leader max distributable)
//! - `Vault::relationship_equity_helper` (`0x44acdc0..0x44ad02c`, 620 B; follower lockup expiry)
//!
//! Target binary: Linux x86-64 `hl-node` #115, SHA-256
//! `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

use std::collections::{BTreeMap, VecDeque};
use std::time::Duration;

use crate::lifecycle::aggregate_vault_equity;
use crate::{finite_clamp_i64, sat_sub_i64, Address, TINY_EPS};

/// Two-form follower map matching node #115's niche-discriminated enum at `vault + 0x50`:
/// sorted `VecDeque` when `[vault + 0x50] != i64::MIN`, `BTreeMap` otherwise.
#[derive(Clone, Debug, PartialEq)]
pub enum FollowerMap<V> {
    Small(VecDeque<(Address, V)>),
    Large(BTreeMap<Address, V>),
}

/// Two persisted follower rows have the same 20-byte address.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DuplicateFollower;

impl std::fmt::Display for DuplicateFollower {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("duplicate key")
    }
}

impl std::error::Error for DuplicateFollower {}

/// Both user_states readers call 0x2da01c0 after decoding all entries.
/// See RE-010-node115-vault-withdrawal/follower-map for the duplicate
/// check and the 64-entry cutoff at 0x2da026f.
impl<V> TryFrom<Vec<(Address, V)>> for FollowerMap<V> {
    type Error = DuplicateFollower;

    fn try_from(mut rows: Vec<(Address, V)>) -> Result<Self, Self::Error> {
        rows.sort_by_key(|row| row.0);
        if rows.windows(2).any(|pair| pair[0].0 == pair[1].0) {
            return Err(DuplicateFollower);
        }
        if rows.len() <= 64 {
            Ok(Self::Small(rows.into()))
        } else {
            Ok(Self::Large(rows.into_iter().collect()))
        }
    }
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

/// Packed `chrono 0.4` `NaiveDateTime` layout observed in node #115 (`0x44acdc0..0x44ad02c`):
/// - `date_raw`: `(year << 13) | (ordinal << 4) | year_flags` (`i32`)
/// - `secs`: seconds since midnight (`0..86_400`)
/// - `nanos`: sub-second nanoseconds (`0..1_000_000_000`)
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NaiveTimestamp {
    pub date_raw: i32,
    pub secs: u32,
    pub nanos: u32,
}

impl NaiveTimestamp {
    /// Unix epoch `1970-01-01 00:00:00.000000000` (`0x44aceec`: `0x00f6_401a`).
    pub const UNIX_EPOCH: Self = Self {
        date_raw: 0x00f6_401a,
        secs: 0,
        nanos: 0,
    };

    /// `chrono::NaiveDateTime::MAX` (`262142-12-31 23:59:59.999999999`, `.rodata` `0x4679d0`).
    pub const MAX: Self = Self {
        date_raw: 0x7fff_d6de,
        secs: 86_399,
        nanos: 999_999_999,
    };
}

/// Minimum/maximum supported years in `chrono::NaiveDate` (`0x16290d0`).
const MIN_CHRONO_YEAR: i32 = -262_143;
const MAX_CHRONO_YEAR: i32 = 262_142;

fn is_leap_year(year: i32) -> bool {
    (year % 4 == 0) && (year % 100 != 0 || year % 400 == 0)
}

/// Proleptic Gregorian days since `1970-01-01` for `(year, month, day)`.
fn days_from_civil(year: i32, month: u32, day: u32) -> i64 {
    let y = i64::from(year) - if month <= 2 { 1 } else { 0 };
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let m = i64::from(month);
    let doy = (153 * (m + if m > 2 { -3 } else { 9 }) + 2) / 5 + i64::from(day) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// Proleptic Gregorian `(year, ordinal_1_based)` from days since `1970-01-01`.
fn year_ordinal_from_days(days: i64) -> (i64, u32) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let m = mp + if mp < 10 { 3 } else { -9 };
    let year = y + if m <= 2 { 1 } else { 0 };
    let jan1 = days_from_civil(year as i32, 1, 1);
    let ordinal = (days - jan1 + 1) as u32;
    (year, ordinal)
}

fn decode_chrono_date_days(date_raw: i32) -> i64 {
    let year = date_raw >> 13;
    let ordinal = ((date_raw >> 4) & 0x1ff) as i64;
    days_from_civil(year, 1, 1) + (ordinal - 1)
}

fn encode_chrono_date_from_days(days: i64) -> Option<i32> {
    let (year_i64, ordinal) = year_ordinal_from_days(days);
    if year_i64 < i64::from(MIN_CHRONO_YEAR) || year_i64 > i64::from(MAX_CHRONO_YEAR) {
        return None;
    }
    let year = year_i64 as i32;
    let jan1_days = days_from_civil(year, 1, 1);
    let rem = (jan1_days + 2).rem_euclid(7) as u32;
    let low3 = if rem == 0 { 7 } else { rem };
    let flags = if is_leap_year(year) { 0u32 } else { 8u32 } | low3;
    Some(((year as u32) << 13 | (ordinal << 4) | flags) as i32)
}

/// Follower lockup start timestamp at offset `+0x24` of the 48-byte follower record.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FollowerLockup {
    pub lockup_start: NaiveTimestamp,
}

impl FollowerMap<FollowerLockup> {
    /// Follower expiry at 0x44acdc0. Only a hit converts vault +0x78
    /// through the same duration helper as the withdrawal gate.
    pub fn lockup_until(&self, user: &Address, lockup_secs: f64) -> NaiveTimestamp {
        follower_lockup_until(self, user, lockup_secs, crate::lockup_duration)
    }
}

/// Reconstructs `Vault::relationship_equity_helper` (`0x44acdc0..0x44ad02c`, follower lockup expiry).
///
/// - Looks up `user` in the two-form `followers` map (`VecDeque` or `BTreeMap`).
/// - If absent, returns [`NaiveTimestamp::UNIX_EPOCH`] without calling `duration_from_secs`.
/// - Otherwise converts `lockup_secs` via `duration_from_secs`, clamps the duration to
///   `i64::MAX` nanoseconds (`0x44acf34..0x44acf4b`), and adds it to `follower.lockup_start`,
///   saturating at [`NaiveTimestamp::MAX`] on calendar overflow (`0x44acfe9..0x44ad009`).
pub fn follower_lockup_until<D>(
    followers: &FollowerMap<FollowerLockup>,
    user: &Address,
    lockup_secs: f64,
    duration_from_secs: D,
) -> NaiveTimestamp
where
    D: FnOnce(f64) -> Duration,
{
    let Some(follower) = followers.get(user) else {
        return NaiveTimestamp::UNIX_EPOCH;
    };
    let duration = duration_from_secs(lockup_secs);
    let total_nanos = duration.as_nanos().min(i64::MAX as u128) as u64;
    let add_secs = total_nanos / 1_000_000_000;
    let add_nanos = total_nanos % 1_000_000_000;

    const SECOND: u32 = 1_000_000_000;
    let start = follower.lockup_start;
    let mut start_nanos = start.nanos;
    if start_nanos >= SECOND {
        if u64::from(start_nanos) + total_nanos < 2_000_000_000 {
            return NaiveTimestamp {
                date_raw: start.date_raw,
                secs: start.secs,
                nanos: start_nanos + total_nanos as u32,
            };
        }
        start_nanos -= SECOND;
    }

    let nanos_sum = u64::from(start_nanos) + add_nanos;
    let carry_sec = nanos_sum / 1_000_000_000;
    let out_nanos = (nanos_sum % 1_000_000_000) as u32;

    let secs_sum = u64::from(start.secs) + add_secs + carry_sec;
    let delta_days = (secs_sum / 86_400) as i64;
    let out_secs = (secs_sum % 86_400) as u32;

    let start_days = decode_chrono_date_days(start.date_raw);
    match encode_chrono_date_from_days(start_days + delta_days) {
        Some(date_raw) => NaiveTimestamp {
            date_raw,
            secs: out_secs,
            nanos: out_nanos,
        },
        None => NaiveTimestamp::MAX,
    }
}
