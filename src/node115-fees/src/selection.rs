//! Node #115 fee tier and rolling-window selection, and its standard perp quote lanes.
//!
//! Target: Linux x86-64 node #115 (`a6e2897c...b5301`). Evidence packet:
//! `research/work-items/RE-004-node115-fee-tier-selection-115`.
//!
//! * `0x54c7b10` (daily driver) sums the exchange-wide 14-day lane, runs `0x54c2af0` for every
//!   user in parallel and writes each returned 0x98-byte record into the fee tracker user map
//!   (`+0x00 = 1`, value `+0x08..+0x80` = record `+0x08..+0x80`, `0x54c8213..0x54c827f`).
//! * `0x54c2af0` first looks the user up in the exchange index at `+0x3ca0` (`0x54c2b5b..0x54c2be6`).
//!   A key of that index gets the empty record vector (`0x54c3396`) before any state read, window
//!   or selection. Otherwise it sums the user's and its sub-accounts' 14-day windows
//!   (`0x3674670`, spot lanes doubled when tracker `+0xac` is set), selects the VIP and MM rows,
//!   applies the stake discount and emits a record for each sub-account, then the user, whose
//!   current state differs from the selected one.
//! * `0x3c15ba0` later reads value `+0x08` (cross) or `+0x10` (add) of an active record, or the
//!   tracker base rates `+0x68`/`+0x70`, and turns the rate into a debit or rebate.
//!
//! Volume lane 0 is a user's add-rate (maker) volume and lane 1 its cross-rate (taker) volume:
//! a fill side's amount goes to lane [`credited_lane`], which is 1 exactly when the fee pass
//! quotes that side with the cross flag (`RE-004-node115-volume-maker-lane-115`). The MM test
//! reads only lane 0, against the exchange-wide lane 0 of the aggregate rows, which only the
//! side 1 writer call credits; the VIP test reads the saturating sum of both lanes. Rate lanes
//! follow the quote: lane 0 is read when the quote's cross flag (input `+0x3c`) is set, lane 1
//! otherwise; lanes 2 and 3 are the spot pair.

use std::collections::{BTreeMap, BTreeSet};
use std::num::NonZeroU32;

use crate::UserAddress;
use node115_assets::qtys::{OverflowKind, OverflowSink};
pub mod driver;
pub mod stake;

/// `edx = 0xe` at `0x54c2da5`, `0x54c2fa4`, `0x54c7cdb` and `0x54c7d63`.
pub const WINDOW_DAYS: u32 = 14;

/// `mul 0x346dc5d63886594b; shr rdx, 0xb` at `0x54c3269..0x54c3270` (exact `/ 10_000`).
pub const VIP_CUTOFF_DIVISOR: u64 = 10_000;

/// Model-domain refusal: the window reached a day outside `i32`. Native date overflow panics
/// at `0x3674a20`; the native key is a packed calendar date, abstracted here as a CE day.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DateOverflow;

#[inline]
fn sat_add(a: u64, b: u64, sink: &mut impl OverflowSink) -> u64 {
    a.checked_add(b).unwrap_or_else(|| {
        sink.report(OverflowKind::UnsignedAdd);
        u64::MAX
    })
}

/// `0x3674670`: sums both lanes of the rows dated `today - 1 ..= today - days` (today is
/// excluded). Each day adds lane 0 then lane 1, saturating with one report per carry.
pub fn rolling_window(
    rows: &BTreeMap<i32, (u64, u64)>,
    today: i32,
    days: u32,
    sink: &mut impl OverflowSink,
) -> Result<(u64, u64), DateOverflow> {
    let (mut lane0, mut lane1) = (0, 0);
    for back in 1..=days {
        let day = i32::try_from(i64::from(today) - i64::from(back)).map_err(|_| DateOverflow)?;
        if let Some(&(a, b)) = rows.get(&day) {
            lane0 = sat_add(a, lane0, sink);
            lane1 = sat_add(b, lane1, sink);
        }
    }
    Ok((lane0, lane1))
}

/// The daily lane a fill side's amount is added to: 1 when the side index equals the fill
/// marker, else 0. Perp `0x4489ec3..0x4489f09` (marker `+0x274`, the user's DEX row at map value
/// `+0x28`; the DEX aggregate row `+0x2f8` gets the amount in lane 0 on the side 1 call); spot
/// `0x3c10c23..0x3c10c43` (marker `+0x284`, row `+0x20`) for the selected user, whose peer takes
/// the complement (`setne` at `0x3c10e64`), the same lane for markers 0 and 1. The perp fee pass
/// sets the quote's cross flag on the same test (`0x4485b6d`); the spot fee pass passes the
/// marker, or the marker xor 1 for side 0 (`0x3c0e59a`, `0x3c0e6d4`), which agrees for markers
/// 0 and 1. Lane 0 is therefore the add-rate (maker) volume.
pub fn credited_lane(side: u8, marker: u8) -> usize {
    usize::from(marker == side)
}

/// Perp DEXes contributing to both sides of daily tier selection, in storage order.
/// Supply (DEX word at +0x50, DEX) pairs and read windows *after* filtering:
/// the account loop at 0x54c2e40 skips even the user lookup, and the exchange
/// loop at 0x54c7d40 skips the call to 0x5b015a0. Mode is the byte at +0xb9a.
pub fn tier_perps<T>(
    mode: u8,
    perps: impl IntoIterator<Item = (u64, T)>,
) -> impl Iterator<Item = T> {
    const MASK: u64 = 0x1ca0_1000_0004_0001;
    perps.into_iter().filter_map(move |(word, dex)| {
        let included =
            mode != 2 || (word <= 60 && MASK & (1 << word) != 0) || matches!(word, 108..=109);
        included.then_some(dex)
    })
}

/// One account's windows: the spot clearinghouse row (`+0x20`) and one row per included perp
/// DEX (`+0x28`). Use [`tier_perps`] before computing the perp windows.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AccountWindows {
    pub spot: (u64, u64),
    pub perps: Vec<(u64, u64)>,
}

/// `0x54c2dc2..0x54c2fce`: spot lanes doubled (saturating) when `weigh_spot` is set, then each
/// perp window added in DEX order.
pub fn account_volume(
    acct: &AccountWindows,
    weigh_spot: bool,
    sink: &mut impl OverflowSink,
) -> (u64, u64) {
    let (mut lane0, mut lane1) = acct.spot;
    if weigh_spot {
        lane0 = sat_add(lane0, lane0, sink);
        lane1 = sat_add(lane1, lane1, sink);
    }
    for &(a, b) in &acct.perps {
        lane0 = sat_add(a, lane0, sink);
        lane1 = sat_add(b, lane1, sink);
    }
    (lane0, lane1)
}

/// `0x54c7ce0..0x54c7dff`: the exchange-wide lane passed to `0x54c2af0` in `r8`. `spot` is
/// the `0x5b012a0` window (doubled, saturating, when tracker `+0xac` is set) and `perps` the
/// `0x5b015a0` windows of [`tier_perps`], added in order with saturation.
pub fn exchange_volume(
    spot: u64,
    weigh_spot: bool,
    perps: &[u64],
    sink: &mut impl OverflowSink,
) -> u64 {
    let start = if weigh_spot {
        sat_add(spot, spot, sink)
    } else {
        spot
    };
    perps.iter().fold(start, |acc, &w| sat_add(w, acc, sink))
}

/// Daily exchange denominator at 0x54c7cce..0x54c7e07. Keys are signed
/// packed dates. Both aggregate readers ignore the second volume lane.
pub fn exchange_volume_from_history<'a>(
    today: crate::rate_selection_triplets::PackedNaiveDate,
    spot: &crate::daily_lanes::DailyVolumes<i32>,
    weigh_spot: bool,
    mode: u8,
    perps: impl IntoIterator<Item = (u64, &'a crate::daily_lanes::DailyVolumes<i32>)>,
    sink: &mut impl OverflowSink,
) -> Result<u64, DateOverflow> {
    let window = |rows: &crate::daily_lanes::DailyVolumes<i32>, sink: &mut _| {
        let mut total = 0;
        for back in 1..=WINDOW_DAYS {
            let key = today.checked_sub_days(back).ok_or(DateOverflow)?.0 as i32;
            if let Some(&(maker, _)) = rows.get(&key) {
                total = sat_add(maker, total, sink);
            }
        }
        Ok::<_, DateOverflow>(total)
    };
    let mut total = window(spot, sink)?;
    if weigh_spot {
        total = sat_add(total, total, sink);
    }
    for rows in tier_perps(mode, perps) {
        total = sat_add(window(rows, sink)?, total, sink);
    }
    Ok(total)
}

/// `0x54c2cc0..0x54c30fc`: the user's account first, then its sub-accounts in stored order.
pub fn aggregate_accounts(accounts: &[(u64, u64)], sink: &mut impl OverflowSink) -> (u64, u64) {
    accounts.iter().fold((0, 0), |(t0, t1), &(a, b)| {
        (sat_add(a, t0, sink), sat_add(b, t1, sink))
    })
}

/// 48-byte VIP row at tracker `+0x08`: rates `+0x00..+0x20` (perp cross, perp add, spot cross,
/// spot add), `ntl_cutoff` `+0x20`, `staking_keep_frac_for_referrer` `+0x28`.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct VipRow {
    pub rates: [f64; 4],
    pub ntl_cutoff: u64,
    pub staking_keep_frac_for_referrer: f64,
}

/// 16-byte MM row at tracker `+0x20`.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct MmRow {
    pub maker_fraction_cutoff: f64,
    pub add: f64,
}

/// 16-byte stake-discount row at tracker `+0x38`.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct StakeRow {
    pub bps_of_max_supply_staked: f64,
    pub discount: f64,
}

/// Tracker inputs read by `0x54c2af0`; `base` is tracker `+0x68..+0x88`.
#[derive(Clone, Copy, Debug)]
pub struct TierTables<'a> {
    pub base: [f64; 4],
    pub vip: &'a [VipRow],
    pub mm: &'a [MmRow],
    pub stake: &'a [StakeRow],
}

/// The `minsd` plus `cmpunordsd` blend used for every tier lane (`0x54c4360`, `0x54c34d0`):
/// a NaN current value takes the candidate; otherwise the candidate wins only when smaller.
#[inline]
pub fn native_min(current: f64, candidate: f64) -> f64 {
    if current.is_nan() || candidate < current {
        candidate
    } else {
        current
    }
}

/// Backward scan `0x54c3260..0x54c327f`: the last row whose `ntl_cutoff / 10_000` (integer
/// floor) does not exceed `total`.
pub fn vip_index(vip: &[VipRow], total: u64) -> Option<usize> {
    (0..vip.len())
        .rev()
        .find(|&i| total >= vip[i].ntl_cutoff / VIP_CUTOFF_DIVISOR)
}

/// `0x54c34a3..0x54c348b`: the product with the converted exchange lane, nonfinite to zero,
/// otherwise saturating truncation to `u64`.
pub fn mm_threshold(cutoff: f64, exchange_lane0: u64) -> u64 {
    let product = cutoff * exchange_lane0 as f64;
    if product.is_finite() {
        product as u64
    } else {
        0
    }
}

/// Backward scan `0x54c349a..0x54c3498`: the last row whose threshold lane 0 (the add-rate, or
/// maker, volume) reaches.
pub fn mm_index(mm: &[MmRow], lane0: u64, exchange_lane0: u64) -> Option<usize> {
    (0..mm.len())
        .rev()
        .find(|&i| lane0 >= mm_threshold(mm[i].maker_fraction_cutoff, exchange_lane0))
}

/// `0x54c3c9d..0x54c3cdf`: the discount of the last row before the first ordered
/// `bps > level`; zero when the first row already exceeds it or the table is empty.
pub fn stake_discount(stake: &[StakeRow], level: f64) -> f64 {
    let mut discount = 0.0;
    for row in stake {
        if row.bps_of_max_supply_staked > level {
            break;
        }
        discount = row.discount;
    }
    discount
}

/// `0x54c3ab9..0x54c3b07`: `(staked as f64 / supply as f64) * 10_000.0`. The native code uses
/// `0.0` instead when `supply` is zero or the staked-amount subtraction at `0x54c3a9d` borrows;
/// see [`stake::level_for_user`] for the stake calculation.
pub fn stake_level_bps(staked: u64, supply: u64) -> f64 {
    if supply == 0 {
        0.0
    } else {
        staked as f64 / supply as f64 * 10_000.0
    }
}

/// `0x3c18260` and `0x3c15bf1` compare the user with these two addresses first.
pub const SPECIAL_USERS: [UserAddress; 2] = [[0xff; 20], [0xfe; 20]];

/// The 0x78-byte state at map value `+0x08` (`+0x70` trial date, `+0x78` factor).
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct FeeState {
    pub rates: [f64; 4],
    pub level: f64,
    pub trial: Option<(NonZeroU32, [f64; 8])>,
    pub factor: f64,
}

impl FeeState {
    /// `0x3c18260` default for a user without a record: base rates, factor `1.0`.
    pub fn default_for(base: [f64; 4]) -> Self {
        Self {
            rates: base,
            level: 0.0,
            trial: None,
            factor: 1.0,
        }
    }

    /// Change test of a sub-account (`0x54c3f9a..0x54c407b`): ordered `f64` equality, so NaN
    /// always differs; the trial parts match when both are absent or both are equal. The user
    /// test (`0x54c4158..0x54c4238`) also treats an old record without a trial as matching;
    /// the two rules differ only for a new state that carries a trial, which
    /// [`select_state`] never returns.
    pub fn differs_from(&self, old: &Self) -> bool {
        #[allow(clippy::float_cmp)]
        let same = self.factor == old.factor
            && self.rates == old.rates
            && self.level == old.level
            && match (self.trial, old.trial) {
                (None, None) => true,
                (Some((a, x)), Some((b, y))) => a == b && x == y,
                _ => false,
            };
        !same
    }
}

/// Reasons this model refuses an input instead of approximating an unmapped branch.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SelectionRefusal {
    /// The existing state has an active trial; this date-free API cannot resolve it.
    /// Use [`crate::daily_trial::select_daily_state`] with the native packed date.
    ActiveTrial,
}

/// `0x54c31c1..0x54c3d3f` for the no-trial path: VIP, then MM, then stake discount.
/// `lanes` is the 14-day `(add, cross)` volume: lane 0, the maker volume, alone meets the MM
/// threshold against `exchange_lane0`; the VIP scan reads the sum of both.
/// `level` is the staked bps value at stack `+0x60` (see [`stake::level_for_user`]).
pub fn select_state(
    t: &TierTables<'_>,
    lanes: (u64, u64),
    exchange_lane0: u64,
    level: f64,
    old: &FeeState,
    sink: &mut impl OverflowSink,
) -> Result<FeeState, SelectionRefusal> {
    if old.trial.is_some() {
        return Err(SelectionRefusal::ActiveTrial);
    }
    let (lane0, lane1) = lanes;
    // `0x54c320f`: lane 1 plus lane 0; on carry the scan reports once per row it tests.
    let total = match lane1.checked_add(lane0) {
        Some(sum) => sum,
        None => {
            if !t.vip.is_empty() {
                sink.report(OverflowKind::UnsignedAdd);
            }
            u64::MAX
        }
    };
    let mut rates = t.base;
    let mut factor = 1.0;
    if let Some(i) = vip_index(t.vip, total) {
        for (rate, &tier) in rates.iter_mut().zip(&t.vip[i].rates) {
            *rate = native_min(*rate, tier);
        }
        factor = t.vip[i].staking_keep_frac_for_referrer;
    }
    if let Some(j) = mm_index(t.mm, lane0, exchange_lane0) {
        rates[1] = native_min(rates[1], t.mm[j].add);
        rates[3] = native_min(rates[3], t.mm[j].add);
    }
    let keep = 1.0 - stake_discount(t.stake, level);
    for rate in &mut rates {
        if 0.0 < *rate {
            *rate *= keep;
        }
    }
    Ok(FeeState {
        rates,
        level,
        trial: None,
        factor,
    })
}

/// The tracker user map (`+0xb0`) as read by `0x3c15ba0` and written by `0x54c7b10`.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct FeeStateMap {
    pub base: [f64; 4],
    pub states: BTreeMap<UserAddress, FeeState>,
}

/// `0x3c18260..0x3c18389`, the state returned to the change test and to fee readers. The two
/// special users read as zero rates, level and factor before any lookup. Otherwise `stored` is
/// the record of an active entry (`byte [entry] != 0`), returned word for word, including its
/// factor (`+0x78`) and trial part. An absent or inactive entry reads as the base default.
pub fn current_state(base: [f64; 4], user: &UserAddress, stored: Option<&FeeState>) -> FeeState {
    if SPECIAL_USERS.contains(user) {
        return FeeState {
            rates: [0.0; 4],
            level: 0.0,
            trial: None,
            factor: 0.0,
        };
    }
    stored
        .copied()
        .unwrap_or_else(|| FeeState::default_for(base))
}

impl FeeStateMap {
    /// Existing state passed to the change test, read through [`current_state`].
    pub fn current(&self, user: &UserAddress) -> FeeState {
        current_state(self.base, user, self.states.get(user))
    }

    /// Writes `new` only when it differs; returns whether a record was emitted and applied.
    pub fn update(&mut self, user: UserAddress, new: FeeState) -> bool {
        let changed = new.differs_from(&self.current(&user));
        if changed {
            self.states.insert(user, new);
        }
        changed
    }

    /// `0x54c2af0` for one user. `index` holds the keys of the exchange index at `+0x3ca0`
    /// (`+0x4820` in `0x54c4510`): an IndexMap whose 48-byte buckets hold the hash, the 20-byte
    /// key at `+8` and 20 more bytes, searched directly when it has one key and through
    /// `0x4717440`/`0x3ed25b0` otherwise. A key returns no records before the state read at
    /// `0x54c2c2b`, so `select` is not called and no window or report happens. Otherwise
    /// `select` receives the user's current state and its result is applied as
    /// [`Self::apply_user`] does. That the index maps sub-accounts to their master is inferred
    /// (RE-010 packets see it reject StartFeeTrial with `0xea` and sub-account creation with
    /// `0xe7`), not established here.
    pub fn select_user<E>(
        &mut self,
        user: UserAddress,
        subs: &[UserAddress],
        index: &BTreeSet<UserAddress>,
        select: impl FnOnce(&FeeState) -> Result<FeeState, E>,
    ) -> Result<Vec<UserAddress>, E> {
        if index.contains(&user) {
            return Ok(Vec::new());
        }
        let new = select(&self.current(&user))?;
        Ok(self.apply_user(user, subs, new))
    }

    /// Applies the selected state of a user that passed the index gate of
    /// [`Self::select_user`]: each sub-account record first (`0x54c3f25..0x54c4152`), then the
    /// user (`0x54c4158..0x54c42f7`). Returns the addresses whose record was emitted, in
    /// emission order.
    pub fn apply_user(
        &mut self,
        user: UserAddress,
        subs: &[UserAddress],
        new: FeeState,
    ) -> Vec<UserAddress> {
        subs.iter()
            .chain([&user])
            .copied()
            .filter(|&a| self.update(a, new))
            .collect()
    }

    /// `0x3c15c13..0x3c15cf0`: zero for the special users; cross reads `+0x08`, add reads
    /// `+0x10` of an active record; otherwise tracker `+0x68` / `+0x70`.
    pub fn perp_rate(&self, user: &UserAddress, cross: bool) -> f64 {
        if SPECIAL_USERS.contains(user) {
            return 0.0;
        }
        let rates = self.states.get(user).map_or(self.base, |s| s.rates);
        if cross { rates[0] } else { rates[1] }
    }
}

/// Standard perp quote words of `0x3c15ba0` (`+0x60` debit, `+0x68` rebate).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PerpQuote {
    pub fee: i64,
    pub debit: u64,
    pub rebate: u64,
}

impl PerpQuote {
    /// The fill caller (`0x4485d6e..0x4485dd1`) stops at `0x44866df` when either word has bit
    /// 63 set, otherwise charges `debit - rebate` to the account.
    pub fn net_charge(&self) -> Option<i64> {
        let debit = i64::try_from(self.debit).ok()?;
        let rebate = i64::try_from(self.rebate).ok()?;
        Some(debit - rebate)
    }
}

/// `0x3c15cf4..0x3c15e91` and `0x3c1648b..0x3c16496` with no DEX multiplier, no reduced
/// factor, no trial and no builder. `referral_discount` is the value returned by `0x3c17390`
/// (zero without an eligible referrer). `None` where the native code panics on a notional
/// that is negative as `i64` (`0x3c15de5`).
pub fn quote_standard_perp(rate: f64, referral_discount: f64, notional: u64) -> Option<PerpQuote> {
    let signed = i64::try_from(notional).ok()?;
    let multiplier = 0.0_f64;
    let (first, second) = if 0.0 > rate {
        let first = (multiplier / (multiplier + 1.0)).min(0.5);
        (first, 1.0 - first)
    } else {
        (multiplier, multiplier.max(1.0))
    };
    let mut b = second * rate * 1.0;
    let mut a = first * rate * 1.0;
    if !(0.0 > a || 0.0 > b) {
        let keep = 1.0 - referral_discount;
        a *= keep;
        b *= keep;
    }
    let product = (b + a) * signed as f64;
    let fee = if product.is_finite() {
        product as i64
    } else {
        0
    };
    Some(PerpQuote {
        fee,
        debit: fee.max(0) as u64,
        rebate: fee.min(0).unsigned_abs(),
    })
}
