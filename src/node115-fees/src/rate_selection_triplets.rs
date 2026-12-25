//! End-to-end pure-Rust reconstruction of Linux x86-64 node `#115`
//! (`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`)
//! per-user fee rate selection triplets:
//!
//! - Triplet A: `0x2beafb0..0x2bec9c8` (`6,680 B`, `1,339` insns; caller `0x24e626e` in `0x24e61b0`)
//! - Triplet B: `0x54c2af0..0x54c4508` (`6,680 B`, `1,339` insns; caller `0x5b35b43` in `0x5b359e0`)
//! - Triplet C: `0x54c4510..0x54c5f28` (`6,680 B`, `1,339` insns; caller `0x5b3cf53` in `0x5b3cdf0`)
//!
//! Evidence packet: `research/work-items/RE-004-i3913-per-user-fee-rate-triplets-emulation-115`.
//!
//! All three FDEs are exact monomorphized / CGU copies of the same per-user daily fee rate
//! selector (`3 × 6,680 B = 20,040 B`):
//!
//! - Triplets A and B share identical exchange struct field displacements (`+0x60` today,
//!   `+0x3f0` spot volume map, `+0x7c8/+0x7d0` perp DEX array, `+0x7d8` fee tracker, `+0x884`
//!   `weigh_spot_volume_double`, `+0xb9a` exchange mode byte, `+0xe78` delegated stake map,
//!   `+0xfb0` free stake map, `+0x3c58` sub-account list map, `+0x3ca0` index gate map,
//!   `+0x40a0` stake-link map) and differ only in CGU-local jump-table base (`0x60a4e0` vs
//!   `0x926a1c`), CGU-local `Location` copy (`0x643b3e0` vs `0x64b6618`, both resolving to
//!   `l1/src/qtys/mod.rs:835:1`), and CGU-local stake-collector / drop callees (`0x235a050` vs
//!   `0x5b7a610`, `0x2c94f00` vs `0x5630000`, `0x277e390` vs `0x50f0280`).
//! - Triplet C shifts all 42 exchange field displacements from `+0x7c8` upward by `+0xb70`
//!   (keeping `+0x60` and `+0x3f0` unchanged), uses jump table `0x926a30`, and calls stake
//!   collector `0x5b9c890`.
//!
//! This module composes the full `#115` execution order—index gate, `0x3c18260` state reader,
//! packed-`NaiveDate` 14-day rolling volume windows (`0x3674670` + `0x16290d0`), spot doubling,
//! mode-2 perp DEX bitmask filtering, VIP/MM backward scans and NaN-aware minimum blends,
//! stake-link / mode-2 fixed-supply / delegated / free / requirements derivation, positive-only
//! stake discount, active-trial overlay (`0x54c3d45..0x54c3ee8`), and ordered sub-account then
//! master change-test emission—with exact overflow-site reporting across all three `#115`
//! `Location` records.

use std::collections::{BTreeMap, BTreeSet};

use node115_assets::qtys::OverflowKind;

use crate::UserAddress;
use crate::daily_trial::{DailyRecord, overlay_daily_trial};
use crate::selection::stake::StakeLink;
use crate::selection::{
    FeeState, MmRow, StakeRow, VipRow, WINDOW_DAYS, current_state, mm_index, native_min,
    stake_discount, stake_level_bps, vip_index,
};

/// Triplet A (`0x2beafb0..0x2bec9c8`) ELF virtual start address.
pub const TRIPLET_A_VA: u64 = 0x2beafb0;
/// Triplet B (`0x54c2af0..0x54c4508`) ELF virtual start address.
pub const TRIPLET_B_VA: u64 = 0x54c2af0;
/// Triplet C (`0x54c4510..0x54c5f28`) ELF virtual start address.
pub const TRIPLET_C_VA: u64 = 0x54c4510;
/// Exact FDE byte length of each triplet copy (`0x1a18`).
pub const TRIPLET_BYTE_LEN: usize = 6_680;
/// Exchange field displacement shift applied to fields `>= +0x7c8` in Triplet C (`0x54c4510`).
pub const TRIPLET_C_FIELD_SHIFT: usize = 0xb70;

/// Exchange mode byte (`+0xb9a` / `+0x170a`) that enables perp DEX filtering and fixed supply.
pub const MODE_2_EXCHANGE_BYTE: u8 = 2;
/// Fixed supply (`10^17` = `0x16345785d8a0000`) substituted when `exchange_mode == 2` and
/// `supply.is_some()` (`0x54c3786..0x54c37aa`).
pub const MODE_2_FIXED_SUPPLY: u64 = 100_000_000_000_000_000;
/// Perp DEX inclusion bitmask for `dex_word <= 60` when `exchange_mode == 2` (`0x54c2e5c`).
/// Bits set: `{0, 18, 44, 53, 55, 58, 59, 60}`.
pub const MODE_2_PERP_DEX_MASK: u64 = 0x1ca0_1000_0004_0001;
/// Start of the inclusive high `dex_word` range (`108..=109`) included when `exchange_mode == 2` (`0x54c2feb`).
pub const MODE_2_PERP_DEX_HIGH_START: u64 = 108;
/// Width of the inclusive mode-2 high `dex_word` range (`108..=109`, `0x54c2feb`).
pub const MODE_2_PERP_DEX_HIGH_COUNT: u64 = 2;

/// Minimum proleptic Gregorian year accepted by `#115` `chrono::NaiveDate` (`0x16290d0`).
pub const PACKED_DATE_MIN_YEAR: i32 = -262_143;
/// Maximum proleptic Gregorian year accepted by `#115` `chrono::NaiveDate` (`0x16290d0`).
pub const PACKED_DATE_MAX_YEAR: i32 = 262_142;

/// Exact `#115` `chrono::NaiveDate` packed `yof` (`(year << 13) | (ordinal << 4) | flags`).
///
/// Matches `0x16290d0` (`NaiveDate::checked_sub_days` / `checked_add_days`) bit-for-bit, including
/// `YearFlags` (`bit 3 = 1` for common years, `0` for leap years; bits `0..3` = weekday `0..=6`
/// Mon..Sun of Dec 31 of the preceding year).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PackedNaiveDate(pub u32);

impl PackedNaiveDate {
    /// Encode a valid proleptic Gregorian `(year, ordinal)` into `#115` packed `NaiveDate` bits.
    pub fn from_year_ordinal(year: i32, ordinal: u32) -> Option<Self> {
        if !(PACKED_DATE_MIN_YEAR..=PACKED_DATE_MAX_YEAR).contains(&year) {
            return None;
        }
        let max_ord = if is_leap_year(year) { 366 } else { 365 };
        if ordinal == 0 || ordinal > max_ord {
            return None;
        }
        let flags = year_flags(year);
        let raw = ((year as u32) << 13) | (ordinal << 4) | flags;
        Some(Self(raw))
    }

    /// Signed proleptic Gregorian year (`(self.0 as i32) >> 13`).
    #[inline]
    pub const fn year(self) -> i32 {
        (self.0 as i32) >> 13
    }

    /// 1-based ordinal day within the year (`(self.0 >> 4) & 0x1ff`).
    #[inline]
    pub const fn ordinal(self) -> u32 {
        (self.0 >> 4) & 0x1ff
    }

    /// Low 4-bit `YearFlags` nibble (`self.0 & 0xf`).
    #[inline]
    pub const fn flags(self) -> u32 {
        self.0 & 0xf
    }

    /// Subtract `days` calendar days, matching `#115` `0x16290d0(self.0, -(days as i32))`.
    ///
    /// Returns `None` if `days > i32::MAX as u32 + 1` or the resulting date underflows
    /// `PACKED_DATE_MIN_YEAR`.
    pub fn checked_sub_days(self, days: u32) -> Option<Self> {
        if days > 0x8000_0000 {
            return None;
        }
        let delta = (days as i32).wrapping_neg();
        let ord = self.ordinal() as i32;
        if let Some(new_ord) = ord.checked_add(delta) {
            let max_ord = if (self.0 & 0x8) != 0 { 365 } else { 366 };
            if new_ord >= 1 && new_ord <= max_ord {
                let updated = (self.0 & !0x1ff0) | ((new_ord as u32) << 4);
                return Some(Self(updated));
            }
        }
        // Slow path across year boundaries (`0x1629106..0x162929b`).
        let days_from_epoch = days_from_ce(self.year(), self.ordinal())?;
        let target_days = days_from_epoch.checked_sub(i64::from(days))?;
        let (new_year, new_ord) = ce_from_days(target_days)?;
        Self::from_year_ordinal(new_year, new_ord)
    }
}

#[inline]
const fn is_leap_year(year: i32) -> bool {
    let rem4 = year & 3;
    if rem4 != 0 {
        return false;
    }
    year % 100 != 0 || year % 400 == 0
}

/// Proleptic Gregorian days since 0000-01-01 (day 0 = 0000-01-01; 1970-01-01 = 719_528).
fn days_from_ce(year: i32, ordinal: u32) -> Option<i64> {
    let y = i64::from(year);
    let prev_y = y - 1;
    let leap_days = prev_y.div_euclid(4) - prev_y.div_euclid(100) + prev_y.div_euclid(400);
    // Count days from year 0 Jan 1 (= day 0). Year 0 is a leap year.
    let base = y * 365 + leap_days + 1;
    base.checked_add(i64::from(ordinal) - 1)
}

/// Inverse of [`days_from_ce`], returning `(year, ordinal)` within chrono bounds.
fn ce_from_days(days: i64) -> Option<(i32, u32)> {
    // Shift so March 1 of year 0 is day 0 (Howard Hinnant algorithm).
    // 0000-01-01 is day 0; 0000-03-01 is day 60 (since year 0 is leap: Jan 31 + Feb 29 = 60).
    let z = days - 60;
    let era = z.div_euclid(146_097);
    let doe = (z - era * 146_097) as u64; // [0, 146096]
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365; // [0, 399]
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100); // [0, 365], Mar 1 = 0
    let mp = (5 * doy + 2) / 153; // [0, 11]
    let d = doy - (153 * mp + 2) / 5 + 1; // [1, 31]
    let m = if mp < 10 { mp + 3 } else { mp - 9 }; // [1, 12]
    let year_i64 = y + i64::from(m <= 2);
    let year = i32::try_from(year_i64).ok()?;
    if !(PACKED_DATE_MIN_YEAR..=PACKED_DATE_MAX_YEAR).contains(&year) {
        return None;
    }
    const CUM_COMMON: [u32; 12] = [0, 31, 59, 90, 120, 151, 181, 212, 243, 273, 304, 334];
    const CUM_LEAP: [u32; 12] = [0, 31, 60, 91, 121, 152, 182, 213, 244, 274, 305, 335];
    let cum = if is_leap_year(year) {
        CUM_LEAP[(m - 1) as usize]
    } else {
        CUM_COMMON[(m - 1) as usize]
    };
    Some((year, cum + (d as u32)))
}

/// Compute `#115` `chrono::YearFlags` (`bit 3 = common`, bits `0..3` = prev Dec 31 weekday Tue=1..Sun=6, Mon=7).
fn year_flags(year: i32) -> u32 {
    // 1970-01-01 is day 719_528 from 0000-01-01 and is Thursday (Mon=0 -> 3).
    // Therefore weekday(day) = (day - 719_528 + 3).rem_euclid(7) = (day + 5).rem_euclid(7).
    // Check: 2024-01-01 -> prev Dec 31 is 2023-12-31 (Sunday = 6); 2025-01-01 -> prev Dec 31 is Tue = 1.
    let jan1 = days_from_ce(year, 1).expect("year already range-checked");
    let prev_dec31 = jan1 - 1;
    // The table at 0x46be3b has no zero weekday, including for Monday.
    let wd = 1 + (prev_dec31 + 4).rem_euclid(7) as u32;
    let common_bit = if is_leap_year(year) { 0 } else { 0x8 };
    common_bit | wd
}

/// Distinct `#115` overflow-report `Location` records reached by the fee-rate selection triplets.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TripletOverflowSite {
    /// `0x6493948`: `l1/src/qtys/impl_ntl.rs:682:1` — rolling window lane adds, spot doubling,
    /// perp DEX lane adds, and account-to-total lane adds.
    VolumeSum,
    /// `0x6492e68`: `l1/src/scaled_vlm.rs:16:21` — VIP `lane1 + lane0` addition carry when
    /// `vip_rows` is non-empty (`0x54c32fe`).
    VipTotalVolume,
    /// `0x64b6618` (Triplets B & C) / `0x643b3e0` (Triplet A): `l1/src/qtys/mod.rs:835:1` —
    /// stake requirements sum carry (`0x54c3a4c`).
    StakeRequirementSum,
}

/// Sink observing ordered `#115` overflow reports with their exact `Location` site.
pub trait TripletOverflowSink {
    fn report(&mut self, site: TripletOverflowSite, kind: OverflowKind);
}

/// No-op [`TripletOverflowSink`].
#[derive(Clone, Copy, Debug, Default)]
pub struct IgnoreTripletOverflows;

impl TripletOverflowSink for IgnoreTripletOverflows {
    #[inline]
    fn report(&mut self, _site: TripletOverflowSite, _kind: OverflowKind) {}
}

/// Recording [`TripletOverflowSink`] preserving exact `(site, kind)` report sequence.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RecordingTripletOverflows(pub Vec<(TripletOverflowSite, OverflowKind)>);

impl TripletOverflowSink for RecordingTripletOverflows {
    fn report(&mut self, site: TripletOverflowSite, kind: OverflowKind) {
        self.0.push((site, kind));
    }
}

/// Refusal/divergence errors of the per-user fee rate selection triplets.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TripletSelectionError {
    /// `0x3674a20`: `NaiveDate - TimeDelta` underflowed while walking the 14-day window.
    DateOverflow,
}

/// One perp DEX entry (`stride 0x510` in `exchange+0x7c8` / `+0x1338`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PerpDexVolumes {
    /// DEX identifier word at `+0x50`, filtered by [`is_included_perp_dex`] in mode 2.
    pub dex_word: u64,
    /// Per-user daily `(lane0_add, lane1_cross)` maps indexed by packed `NaiveDate` bits.
    pub users: BTreeMap<UserAddress, BTreeMap<u32, (u64, u64)>>,
}

/// Exchange & tracker read-only state consumed by `#115` triplets `0x2beafb0`, `0x54c2af0`,
/// and `0x54c4510`.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct FeeSelectionContext {
    /// Exchange mode byte (`+0xb9a` in A/B, `+0x170a` in C).
    pub exchange_mode: u8,
    /// Packed `NaiveDate` read from `exchange+0x60` for every 14-day volume window (`0x54c2c3c`).
    pub window_today: u32,
    /// Tracker `+0xac` (`exchange+0x884` / `+0x13f4`): saturating-double spot volume lanes.
    pub weigh_spot_volume_double: bool,
    /// Tracker base rates (`+0x68..+0x88`): `[perp_cross, perp_add, spot_cross, spot_add]`.
    pub base_rates: [f64; 4],
    /// Tracker VIP rows (`+0x08/+0x10`).
    pub vip_rows: Vec<VipRow>,
    /// Tracker MM rows (`+0x20/+0x28`).
    pub mm_rows: Vec<MmRow>,
    /// Tracker stake-discount rows (`+0x38/+0x40`).
    pub stake_rows: Vec<StakeRow>,
    /// Active fee states in tracker user map (`+0xb0`), read through `0x3c18260`.
    pub fee_states: BTreeMap<UserAddress, FeeState>,
    /// Keys present in the `+0x3ca0` (`+0x4810` in C) index gate; hits return empty records
    /// immediately before any state read, volume scan, or stake query.
    pub excluded_index: BTreeSet<UserAddress>,
    /// Per-master ordered sub-account address lists (`+0x3c58` / `+0x47c8`).
    pub sub_accounts: BTreeMap<UserAddress, Vec<UserAddress>>,
    /// Spot clearinghouse per-user daily `(lane0, lane1)` maps (`+0x3f0`).
    pub spot_volumes: BTreeMap<UserAddress, BTreeMap<u32, (u64, u64)>>,
    /// Perp DEX slice (`+0x7c8/+0x7d0` / `+0x1338/+0x1340`) in storage order.
    pub perp_dexes: Vec<PerpDexVolumes>,
    /// Stake-link overrides (`+0x40a0` / `+0x4c10`). Absent users default to [`StakeLink::Own`].
    pub stake_links: BTreeMap<UserAddress, StakeLink>,
    /// Delegated stake wei by stake owner (`0x4221a90` on `+0xe78` / `+0x19e8`).
    pub delegated_stakes: BTreeMap<UserAddress, u64>,
    /// Free stake wei by stake owner (`+0xfb0` / `+0x1b20`).
    pub free_stakes: BTreeMap<UserAddress, u64>,
    /// Stake requirements collector results by stake owner (`0x235a050`/`0x5b7a610`/`0x5b9c890`).
    /// Absent owners default to `Ok(vec![])`.
    pub stake_requirements: BTreeMap<UserAddress, Result<Vec<u64>, u16>>,
}

/// Per-call arguments passed to `0x2beafb0` / `0x54c2af0` / `0x54c4510`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FeeSelectionRequest {
    /// Target user (`rdx`).
    pub user: UserAddress,
    /// Packed date argument (`ecx`, saved to `[rsp+0x14]`) used for trial expiry comparison and
    /// tag `0` / `1` emitted record day. Independent of `exchange+0x60` (`window_today`).
    pub trial_today: u32,
    /// Exchange-wide 14-day maker volume lane 0 (`r8`).
    pub exchange_lane0: u64,
    /// Optional total supply (`r9` discriminant, `[rsp+0x8]` payload).
    pub supply: Option<u64>,
}

/// Mode-2 perp DEX inclusion predicate (`0x54c2e44..0x54c2ff9`).
#[inline]
pub const fn is_included_perp_dex(exchange_mode: u8, dex_word: u64) -> bool {
    if exchange_mode != MODE_2_EXCHANGE_BYTE {
        return true;
    }
    if dex_word <= 60 {
        (MODE_2_PERP_DEX_MASK & (1u64 << dex_word)) != 0
    } else {
        dex_word.wrapping_sub(MODE_2_PERP_DEX_HIGH_START) < MODE_2_PERP_DEX_HIGH_COUNT
    }
}

#[inline]
fn sat_add_site(
    a: u64,
    b: u64,
    site: TripletOverflowSite,
    sink: &mut impl TripletOverflowSink,
) -> u64 {
    a.checked_add(b).unwrap_or_else(|| {
        sink.report(site, OverflowKind::UnsignedAdd);
        u64::MAX
    })
}

/// Exact `#115` `0x3674670` 14-day rolling window over packed `NaiveDate` keys.
///
/// Evaluates `1..=days` `checked_sub_days` even when `rows` is empty, matching the native
/// empty-row default fallback (`0x64fd958` / `0x64fda80`).
pub fn rolling_window_packed(
    rows: Option<&BTreeMap<u32, (u64, u64)>>,
    window_today: u32,
    days: u32,
    sink: &mut impl TripletOverflowSink,
) -> Result<(u64, u64), TripletSelectionError> {
    if days == 0 {
        return Ok((0, 0));
    }
    let today = PackedNaiveDate(window_today);
    let (mut lane0, mut lane1) = (0u64, 0u64);
    for back in 1..=days {
        let day = today
            .checked_sub_days(back)
            .ok_or(TripletSelectionError::DateOverflow)?;
        if let Some(&(a, b)) = rows.and_then(|map| map.get(&day.0)) {
            lane0 = sat_add_site(a, lane0, TripletOverflowSite::VolumeSum, sink);
            lane1 = sat_add_site(b, lane1, TripletOverflowSite::VolumeSum, sink);
        }
    }
    Ok((lane0, lane1))
}

#[allow(clippy::float_cmp)]
fn same_rates_level_factor(new: &FeeState, old: &FeeState) -> bool {
    new.factor == old.factor && new.rates == old.rates && new.level == old.level
}

#[allow(clippy::float_cmp)]
fn sub_account_differs(new: &FeeState, old: &FeeState) -> bool {
    if !same_rates_level_factor(new, old) {
        return true;
    }
    match (&new.trial, &old.trial) {
        (Some((a_end, a_words)), Some((b_end, b_words))) => a_words != b_words || a_end != b_end,
        (None, None) => false,
        _ => true,
    }
}

#[allow(clippy::float_cmp)]
fn master_user_differs(new: &FeeState, old: &FeeState) -> bool {
    if !same_rates_level_factor(new, old) {
        return true;
    }
    match (&new.trial, &old.trial) {
        (Some((a_end, a_words)), Some((b_end, b_words))) => a_words != b_words || a_end != b_end,
        (_, old_trial) => old_trial.is_some(),
    }
}

impl FeeSelectionContext {
    /// Read a user's current fee state via `#115` `0x3c18260` rules (`SPECIAL_USERS` zeroed,
    /// active stored record word-for-word, otherwise base rates + level 0.0 + factor 1.0).
    #[inline]
    pub fn current_fee_state(&self, user: &UserAddress) -> FeeState {
        current_state(self.base_rates, user, self.fee_states.get(user))
    }

    /// Resolve a user's staked bps level (`0x54c3534..0x54c3c5b`, `0x54c42fc..0x54c430b`).
    pub fn resolve_stake_level(
        &self,
        user: UserAddress,
        supply: Option<u64>,
        sink: &mut impl TripletOverflowSink,
    ) -> f64 {
        let link = self
            .stake_links
            .get(&user)
            .copied()
            .unwrap_or(StakeLink::Own);
        let owner = match link {
            StakeLink::Own => user,
            StakeLink::Linked(linked) => linked,
            StakeLink::Excluded => return 0.0,
        };
        let Some(raw_supply) = supply else {
            return 0.0;
        };
        let effective_supply = if self.exchange_mode == MODE_2_EXCHANGE_BYTE {
            MODE_2_FIXED_SUPPLY
        } else {
            raw_supply
        };
        let delegated = self.delegated_stakes.get(&owner).copied().unwrap_or(0);
        if delegated == 0 {
            return 0.0;
        }
        let free = self.free_stakes.get(&owner).copied().unwrap_or(0);
        let amounts: &[u64] = match self.stake_requirements.get(&owner) {
            Some(Ok(vec)) => vec.as_slice(),
            Some(Err(_)) => return 0.0,
            None => &[],
        };
        let deduction = if amounts.is_empty() {
            0
        } else {
            let required = amounts.iter().fold(0u64, |acc, &x| {
                sat_add_site(x, acc, TripletOverflowSite::StakeRequirementSum, sink)
            });
            required.saturating_sub(free)
        };
        let Some(net_staked) = delegated.checked_sub(deduction) else {
            return 0.0;
        };
        if effective_supply == 0 {
            return 0.0;
        }
        stake_level_bps(net_staked, effective_supply)
    }

    /// Execute the full `#115` per-user fee rate selection triplet (`0x2beafb0`, `0x54c2af0`,
    /// `0x54c4510`), returning emitted `0x98`-byte [`DailyRecord`]s in exact native order
    /// (changed sub-accounts first in list order, then master user if changed).
    pub fn select_user_fee_records(
        &self,
        req: &FeeSelectionRequest,
        sink: &mut impl TripletOverflowSink,
    ) -> Result<Vec<DailyRecord>, TripletSelectionError> {
        // 1. Index gate (+0x3ca0 / +0x4810): short-circuits before any state/volume/stake read.
        if self.excluded_index.contains(&req.user) {
            return Ok(Vec::new());
        }

        // 2. Read master user's current state once (`0x54c2c2b` -> `[rsp+0x280]`).
        let user_old = self.current_fee_state(&req.user);

        // 3. Look up sub-account list (`0x54c2c6f`).
        let subs: &[UserAddress] = self
            .sub_accounts
            .get(&req.user)
            .map(Vec::as_slice)
            .unwrap_or(&[]);

        // 4. Aggregate 14-day rolling volume across `[user, ...subs]` (`0x54c2cc0..0x54c31c0`).
        let (mut total_l0, mut total_l1) = (0u64, 0u64);
        for &acct in std::iter::once(&req.user).chain(subs.iter()) {
            let (mut acct_l0, mut acct_l1) = rolling_window_packed(
                self.spot_volumes.get(&acct),
                self.window_today,
                WINDOW_DAYS,
                sink,
            )?;
            if self.weigh_spot_volume_double {
                acct_l0 = sat_add_site(acct_l0, acct_l0, TripletOverflowSite::VolumeSum, sink);
                acct_l1 = sat_add_site(acct_l1, acct_l1, TripletOverflowSite::VolumeSum, sink);
            }
            for dex in &self.perp_dexes {
                if !is_included_perp_dex(self.exchange_mode, dex.dex_word) {
                    continue;
                }
                let (dex_l0, dex_l1) = rolling_window_packed(
                    dex.users.get(&acct),
                    self.window_today,
                    WINDOW_DAYS,
                    sink,
                )?;
                acct_l0 = sat_add_site(dex_l0, acct_l0, TripletOverflowSite::VolumeSum, sink);
                acct_l1 = sat_add_site(dex_l1, acct_l1, TripletOverflowSite::VolumeSum, sink);
            }
            total_l0 = sat_add_site(acct_l0, total_l0, TripletOverflowSite::VolumeSum, sink);
            total_l1 = sat_add_site(acct_l1, total_l1, TripletOverflowSite::VolumeSum, sink);
        }

        // 5. VIP scan & 4-lane NaN-aware minimum blend (`0x54c31c1..0x54c33d5`, `0x54c4360..`).
        let vip_total = match total_l1.checked_add(total_l0) {
            Some(sum) => sum,
            None => {
                if !self.vip_rows.is_empty() {
                    sink.report(
                        TripletOverflowSite::VipTotalVolume,
                        OverflowKind::UnsignedAdd,
                    );
                }
                u64::MAX
            }
        };
        let mut rates = self.base_rates;
        let mut factor = 1.0_f64;
        if let Some(idx) = vip_index(&self.vip_rows, vip_total) {
            let row = &self.vip_rows[idx];
            for (rate, &tier) in rates.iter_mut().zip(&row.rates) {
                *rate = native_min(*rate, tier);
            }
            factor = row.staking_keep_frac_for_referrer;
        }

        // 6. MM scan & lanes 1/3 NaN-aware minimum blend (`0x54c33d6..0x54c3533`).
        if let Some(idx) = mm_index(&self.mm_rows, total_l0, req.exchange_lane0) {
            let add = self.mm_rows[idx].add;
            rates[1] = native_min(rates[1], add);
            rates[3] = native_min(rates[3], add);
        }

        // 7. Staked bps level derivation (`0x54c3534..0x54c3c5b`).
        let level = self.resolve_stake_level(req.user, req.supply, sink);

        // 8. Stake discount scan & positive-only rate scaling (`0x54c3c5c..0x54c3d44`).
        let keep = 1.0 - stake_discount(&self.stake_rows, level);
        for rate in &mut rates {
            if 0.0 < *rate {
                *rate *= keep;
            }
        }

        // 9. Active trial overlay (`0x54c3d45..0x54c3ee8`).
        let selected = FeeState {
            rates,
            level,
            trial: None,
            factor,
        };
        let daily = overlay_daily_trial(selected, &user_old, &self.stake_rows, req.trial_today);

        // 10. Ordered change-test emission: sub-accounts first, then cached master user.
        let mut records = Vec::new();
        for &sub in subs {
            let sub_old = self.current_fee_state(&sub);
            if sub_account_differs(&daily.state, &sub_old) {
                records.push(DailyRecord {
                    tag: daily.record_tag,
                    day: daily.record_day,
                    state: daily.state,
                    user: sub,
                });
            }
        }
        if master_user_differs(&daily.state, &user_old) {
            records.push(DailyRecord {
                tag: daily.record_tag,
                day: daily.record_day,
                state: daily.state,
                user: req.user,
            });
        }

        Ok(records)
    }
}
