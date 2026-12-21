//! Detailed spot fee breakdown `0x3c16680` (`3,344 B`) and its two `#115` callers
//! (`0x3c11de0`, `0x3c00900`) for Linux x86-64 node #115
//! (`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`).
//!
//! Evidence packet: `research/work-items/RE-004-i3913-spot-fee-breakdown-emulation-115`.
//!
//! - `0x3c16680` computes the `0x88`-byte spot fee breakdown (`referral`, `builder`, `debit`,
//!   `rebate`, `trial`, and two-leg `split`), using `0x3c17390` (active referral discount),
//!   `0x3c154d0` (builder incremental staking discount), and `0x3c15810` (referrer reward
//!   fraction).
//! - `0x3c11de0` (`[0x3c11de0, 0x3c12005)`) resolves the spot pair's [`SpotPricingMode`] via
//!   `0x3d4e450` / `0x3c07600`, looks up the optional group multiplier through `A+0x58 -> A+0xe8`,
//!   reads `scale` from `A+0x1c8`, and delegates to `0x3c16680`.
//! - `0x3c00900` (`[0x3c00900, 0x3c00bce)`) looks up a fee group in `A+0xe8`, invokes `0x3c16680`
//!   in preview mode (`settle = false`, `pricing = Scaled`, `cross = true`, `builder = None`), and
//!   rejects missing (`code = 4`) or halted (`[row+0x78] == 2` / [`SpotFeeGroupTarget::Rejected`],
//!   returning `[row+0x79]`) groups.

use std::collections::{BTreeMap, BTreeSet};

use node115_assets::qtys::OverflowKind;

use crate::UserAddress;
use crate::credit::SecondarySplitRow;
use crate::fill_settlement::{FillQuoteRecord, REFERRED};
use crate::selection::{SPECIAL_USERS, StakeRow};

/// Divisor for `SpotPricingMode::Fifth` (`#115` `.rodata` `0x4593d0`, `5.0`).
pub const SPOT_FIFTH_DIVISOR: f64 = 5.0;

/// Divisor for explicit builder fee rates (`#115` `.rodata` `0x459510`, `100_000.0`).
pub const BUILDER_RATE_DENOM: f64 = 100_000.0;

/// Active referral discount cutoff in `0x3c17390` (`(sum >> 8) <= 0x9502f8` <-> `< 2_500_000_000`).
pub const REFERRAL_DISCOUNT_VOLUME_CUTOFF: u64 = 2_500_000_000;

/// Referrer reward cutoff in `0x3c15810` (`(sum >> 11) <= 0x2e90edc` <-> `< 100_000_000_000`).
pub const REFERRER_REWARD_VOLUME_CUTOFF: u64 = 100_000_000_000;

/// Error code returned by `0x3c00900` when the fee group is absent (`0x3c00a6d`, `0x3c00b27`).
pub const CALLER_MISSING_GROUP_ERR: u8 = 4;

/// Group status byte rejected by `0x3c00900` after quoting (`0x3c00ad3`).
pub const CALLER_HALTED_GROUP_STATUS: u8 = 2;

/// Spot pricing transformation selected by request byte `+0x19` (`0x3d4e450` return value).
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SpotPricingMode {
    /// Mode `0`: `(first, second) = (0.0, rate)`.
    Standard = 0,
    /// Mode `1`: `(first, second) = (0.0, rate / 5.0)`.
    Fifth = 1,
    /// Mode `2`: `r = max(rate, 0.0) * scale`; `(r * m, r * max(m, 1.0))`.
    Scaled = 2,
}

impl TryFrom<u8> for SpotPricingMode {
    type Error = u8;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            0 => Ok(Self::Standard),
            1 => Ok(Self::Fifth),
            2 => Ok(Self::Scaled),
            other => Err(other),
        }
    }
}

/// Overflow report sites emitted by `0x3c16680` and its volume-folding helpers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SpotFeeOverflowSite {
    /// `0x646e990` (`l1/src/qtys/impl_ntl.rs:682:1`) inside `0x3c17390`, `0x3c154d0`, `0x3c15810`.
    VolumeSum,
    /// `0x64765d0` (`l1/src/qtys/mod.rs:833:1`) on `debit + builder_charge` carry (`0x3c16c34`).
    DebitBuilderAdd,
    /// `0x64935f8` (`l1/src/qtys/impl_ntl.rs:70:1`) on `amount - left` signed overflow
    /// (`0x3c16be4`, `0x3c1719b`).
    SplitResidualSub,
}

/// Receives each saturation report emitted during a spot fee breakdown, in execution order.
pub trait SpotFeeOverflowSink {
    fn report(&mut self, site: SpotFeeOverflowSite, kind: OverflowKind);
}

/// Overflow sink that discards all reports.
#[derive(Clone, Copy, Debug, Default)]
pub struct IgnoreSpotFeeOverflows;

impl SpotFeeOverflowSink for IgnoreSpotFeeOverflows {
    fn report(&mut self, _site: SpotFeeOverflowSite, _kind: OverflowKind) {}
}

/// Overflow sink that records `(site, kind)` pairs in exact emission order.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RecordingSpotFeeOverflows(pub Vec<(SpotFeeOverflowSite, OverflowKind)>);

impl SpotFeeOverflowSink for RecordingSpotFeeOverflows {
    fn report(&mut self, site: SpotFeeOverflowSite, kind: OverflowKind) {
        self.0.push((site, kind));
    }
}

/// Error returned when `0x3c16680` would panic on an invalid input.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SpotFeeError {
    /// `notional >= 2^63` (`i64::try_from(notional)` fails at `0x3c16f74`,
    /// `l1/src/qtys/mod.rs:847:1`).
    NegativeNotional,
}

/// Active per-user fee state stored at map value `+0x08..+0x80` (`+0x00 != 0`).
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct SpotUserFeeState {
    /// `[perp_cross, perp_add, spot_cross (+0x18), spot_add (+0x20)]`.
    pub rates: [f64; 4],
    /// Staking level (`+0x28`) compared against `stake_tiers`.
    pub staked_bps: f64,
    /// Pre-trial rates (`+0x50..+0x70`; `+0x60` spot cross, `+0x68` spot add).
    pub previous_rates: [f64; 4],
    /// Whether an active fee trial is recorded (`DWORD [+0x70] != 0`).
    pub trial_active: bool,
    /// `staking_keep_frac_for_referrer` (`+0x78`), default `1.0`.
    pub referrer_scale: f64,
}

impl Default for SpotUserFeeState {
    fn default() -> Self {
        Self {
            rates: [0.0; 4],
            staked_bps: 0.0,
            previous_rates: [0.0; 4],
            trial_active: false,
            referrer_scale: 1.0,
        }
    }
}

/// One user entry in the fee tracker map (`tracker + 0xb0`).
#[derive(Clone, Debug, Default, PartialEq)]
pub struct SpotUserRecord {
    /// Active fee state (`+0x00` tag byte `!= 0`).
    pub state: Option<SpotUserFeeState>,
    /// Cumulative volume words from the `+0xa0` two-representation (`VecDeque`/`BTreeMap`) ledger.
    pub token_volumes: Vec<u64>,
    /// Optional referrer address (`+0xc4 == 1`, address `+0xc5..+0xd9`).
    pub referrer: Option<UserAddress>,
}

/// Fee tracker state read by `0x3c16680` and its helpers `0x3c17390`, `0x3c154d0`, `0x3c15810`.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct SpotFeeTracker {
    /// Ascending `(bps_of_max_supply_staked, discount)` rows (`tracker + 0x38/+0x40`).
    pub stake_tiers: Vec<StakeRow>,
    /// Base fee rates (`tracker + 0x68..+0x88`; indices `2`/`3` are spot cross/add).
    pub base_rates: [f64; 4],
    /// Referral discount rate (`tracker + 0x88`) returned by `0x3c17390`.
    pub referral_discount_rate: f64,
    /// Nonzero-mode referrer reward fraction (`tracker + 0x90`) returned by `0x3c15810`.
    pub spot_referrer_fraction: f64,
    /// User map (`tracker + 0xb0`).
    pub users: BTreeMap<UserAddress, SpotUserRecord>,
}

/// Explicit builder fee specification pointed to by request `+0x28`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SpotBuilderOrder {
    /// Secondary split rows (`+0x00..+0x18`), cloned verbatim into the breakdown.
    pub shares: Vec<SecondarySplitRow>,
    /// Explicit fee rate in tenths of a basis point (`+0x18`, divided by `100_000.0`).
    pub fee_rate: u64,
    /// Primary builder recipient address (`+0x20..+0x34`).
    pub address: UserAddress,
}

/// `0x48`-byte request struct passed in `rdx` to `0x3c16680`.
#[derive(Clone, Debug, PartialEq)]
pub struct SpotFeeRequest<'a> {
    /// Optional group multiplier (`+0x00` tag, `+0x08` payload); defaults to `0.0` when `None`.
    pub multiplier: Option<f64>,
    /// Scale factor (`+0x10`) applied in [`SpotPricingMode::Scaled`].
    pub scale: f64,
    /// Settlement flag (`+0x18`): `false` returns preview/prior-rate quote without trial,
    /// builder, or referral settlement; `true` computes the full settlement breakdown.
    pub settle: bool,
    /// Pricing mode (`+0x19`).
    pub pricing: SpotPricingMode,
    /// Unsigned notional (`+0x20`), required to fit in `i64` (`< 2^63`).
    pub notional: u64,
    /// Optional builder order (`+0x28`).
    pub builder: Option<&'a SpotBuilderOrder>,
    /// Trading user address (`+0x30..+0x44`).
    pub user: UserAddress,
    /// Lane selector (`+0x44`): `true` uses spot cross (`rates[2]`), `false` uses spot add
    /// (`rates[3]`).
    pub cross: bool,
    /// Market/reward mode byte (`+0x45`) forwarded to `0x3c154d0` and `0x3c15810`.
    pub mode: u8,
}

/// Referral reward entry at output `+0x00..+0x28`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SpotReferralCredit {
    pub amount: u64,
    pub recipient: UserAddress,
}

/// Builder fee entry at output `+0x28..+0x60`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SpotBuilderCredit {
    pub shares: Vec<SecondarySplitRow>,
    pub amount: u64,
    pub address: UserAddress,
}

/// `0x88`-byte spot fee breakdown written through `rdi` by `0x3c16680`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SpotFeeBreakdown {
    pub referral: Option<SpotReferralCredit>,
    pub builder: Option<SpotBuilderCredit>,
    pub debit: u64,
    pub rebate: u64,
    pub trial: u64,
    /// `[first_leg_share (+0x78), residual_share (+0x80)]`.
    pub split: [i64; 2],
}

impl SpotFeeBreakdown {
    /// Converts this breakdown into the [`FillQuoteRecord`] layout consumed by
    /// [`crate::spot_fill::settle_spot_fill`] (`0x3c10000`).
    pub fn to_fill_quote_record(&self) -> FillQuoteRecord {
        let (tag, referral_amount, referrer) = match self.referral {
            Some(credit) => (REFERRED, credit.amount, credit.recipient),
            None => (0, 0, [0u8; 20]),
        };
        let builder = self
            .builder
            .as_ref()
            .map(|b| (b.shares.clone(), b.amount, b.address));
        FillQuoteRecord {
            tag,
            referral_amount,
            referrer,
            builder,
            debit: self.debit,
            rebate: self.rebate,
            trial: self.trial,
        }
    }
}

/// Exact x86-64 `maxsd dst, src`: returns `dst` iff `dst > src` (ordered), otherwise `src`.
#[inline]
fn native_max(dst: f64, src: f64) -> f64 {
    if dst > src { dst } else { src }
}

/// Exact `#115` `f64 -> i64` conversion used at all truncation sites in `0x3c16680`:
/// non-finite (`±inf`, `NaN`) yields `0`; finite values saturate to `[i64::MIN, i64::MAX]`.
#[inline]
pub fn float_to_i64_node115(value: f64) -> i64 {
    if !value.is_finite() { 0 } else { value as i64 }
}

/// Exact `#115` staking tier scan (`0x3c15568..0x3c155bd`, `0x3c15798..0x3c157e0`,
/// `0x3c15adb..0x3c15b82`): last row before the first ordered `bps > level`.
fn stake_discount_native(tiers: &[StakeRow], level: f64) -> f64 {
    let mut selected = 0.0;
    for row in tiers {
        if row.bps_of_max_supply_staked > level {
            break;
        }
        selected = row.discount;
    }
    selected
}

fn sum_volumes(volumes: &[u64], sink: &mut impl SpotFeeOverflowSink) -> u64 {
    let mut total = 0u64;
    for &word in volumes {
        total = match total.checked_add(word) {
            Some(sum) => sum,
            None => {
                sink.report(SpotFeeOverflowSite::VolumeSum, OverflowKind::UnsignedAdd);
                u64::MAX
            }
        };
    }
    total
}

impl SpotFeeTracker {
    fn staked_level(&self, address: &UserAddress) -> f64 {
        if SPECIAL_USERS.contains(address) {
            return 0.0;
        }
        self.users
            .get(address)
            .and_then(|u| u.state)
            .map_or(0.0, |s| s.staked_bps)
    }

    /// `#115` `0x3c17390`: returns `referral_discount_rate` if `user` has a referrer and its
    /// saturating token-volume sum is strictly below [`REFERRAL_DISCOUNT_VOLUME_CUTOFF`].
    pub fn active_referral_discount(
        &self,
        user: &UserAddress,
        sink: &mut impl SpotFeeOverflowSink,
    ) -> f64 {
        let Some(record) = self.users.get(user) else {
            return 0.0;
        };
        if record.referrer.is_none() {
            return 0.0;
        }
        let total = sum_volumes(&record.token_volumes, sink);
        if total < REFERRAL_DISCOUNT_VOLUME_CUTOFF {
            self.referral_discount_rate
        } else {
            0.0
        }
    }

    /// `#115` `0x3c154d0`: builder incremental staking discount.
    ///
    /// Returns `None` when `mode != 0` or the builder's staking discount is `0.0`. Otherwise folds
    /// `user`'s token volumes (discarding the sum, preserving overflow reports) and returns
    /// `Some(user_scale * max(builder_discount - user_discount, 0.0))`.
    pub fn builder_incremental_discount(
        &self,
        builder: &UserAddress,
        user: &UserAddress,
        mode: u8,
        sink: &mut impl SpotFeeOverflowSink,
    ) -> Option<f64> {
        if mode != 0 {
            return None;
        }
        let builder_discount = stake_discount_native(&self.stake_tiers, self.staked_level(builder));
        if builder_discount == 0.0 {
            return None;
        }
        let (own_staked, own_scale) = match self.users.get(user) {
            Some(record) => {
                let _ = sum_volumes(&record.token_volumes, sink);
                match record.state {
                    Some(state) => (state.staked_bps, state.referrer_scale),
                    None => (0.0, 1.0),
                }
            }
            None => (0.0, 1.0),
        };
        let own_discount = stake_discount_native(&self.stake_tiers, own_staked);
        Some(own_scale * native_max(builder_discount - own_discount, 0.0))
    }

    /// `#115` `0x3c15810`: referrer reward fraction.
    ///
    /// Folds `user`'s token volumes first; if the total reaches [`REFERRER_REWARD_VOLUME_CUTOFF`],
    /// returns `0.0` regardless of `mode`. Otherwise returns `spot_referrer_fraction` when
    /// `mode != 0`, or `max(user_scale * (referrer_discount - user_discount), 0.0)` when
    /// `referrer_discount > 0.0`.
    pub fn referrer_reward_fraction(
        &self,
        referrer: &UserAddress,
        user: &UserAddress,
        mode: u8,
        sink: &mut impl SpotFeeOverflowSink,
    ) -> f64 {
        let (volume, own_staked, own_scale) = match self.users.get(user) {
            Some(record) => {
                let total = sum_volumes(&record.token_volumes, sink);
                let (staked, scale) = match record.state {
                    Some(state) => (state.staked_bps, state.referrer_scale),
                    None => (0.0, 1.0),
                };
                (total, staked, scale)
            }
            None => (0, 0.0, 1.0),
        };
        if volume >= REFERRER_REWARD_VOLUME_CUTOFF {
            return 0.0;
        }
        if mode != 0 {
            return self.spot_referrer_fraction;
        }
        let ref_discount = stake_discount_native(&self.stake_tiers, self.staked_level(referrer));
        if ref_discount > 0.0 {
            let own_discount = stake_discount_native(&self.stake_tiers, own_staked);
            native_max(own_scale * (ref_discount - own_discount), 0.0)
        } else {
            0.0
        }
    }

    fn spot_legs(
        &self,
        req: &SpotFeeRequest<'_>,
        rates: [f64; 4],
        sink: &mut impl SpotFeeOverflowSink,
    ) -> (f64, f64) {
        let rate = if req.cross { rates[2] } else { rates[3] };
        let (first, second) = match req.pricing {
            SpotPricingMode::Standard => (0.0, rate),
            SpotPricingMode::Fifth => (0.0, rate / SPOT_FIFTH_DIVISOR),
            SpotPricingMode::Scaled => {
                let r = native_max(rate, 0.0) * req.scale;
                let m = req.multiplier.unwrap_or(0.0);
                (r * m, r * native_max(m, 1.0))
            }
        };
        if second < 0.0 || first < 0.0 {
            (first, second)
        } else {
            let keep = 1.0 - self.active_referral_discount(&req.user, sink);
            (first * keep, second * keep)
        }
    }

    /// `#115` `0x3c16680`: computes the complete spot fee breakdown.
    ///
    /// Matches `#115` evaluation order exactly, including invoking `0x3c17390` (and its volume
    /// overflow reports) on the selected legs before checking `req.notional < 2^63`.
    pub fn spot_fee_breakdown(
        &self,
        req: &SpotFeeRequest<'_>,
        sink: &mut impl SpotFeeOverflowSink,
    ) -> Result<SpotFeeBreakdown, SpotFeeError> {
        let (active_rates, trial_previous) = if SPECIAL_USERS.contains(&req.user) {
            ([0.0; 4], None)
        } else if let Some(state) = self.users.get(&req.user).and_then(|row| row.state) {
            (
                state.rates,
                state.trial_active.then_some(state.previous_rates),
            )
        } else {
            (self.base_rates, None)
        };

        let old_legs = trial_previous.map(|prev| self.spot_legs(req, prev, sink));
        let (first, second) = if req.settle {
            self.spot_legs(req, active_rates, sink)
        } else {
            old_legs.unwrap_or_else(|| self.spot_legs(req, active_rates, sink))
        };

        let signed_notional = i64::try_from(req.notional).map_err(|_| SpotFeeError::NegativeNotional)?;
        let n = signed_notional as f64;
        let rate = second + first;
        let fee = float_to_i64_node115(rate * n);
        let mut debit = fee.max(0) as u64;
        let rebate = fee.min(0).unsigned_abs();

        let split = |amount: i64, sink: &mut dyn SpotFeeOverflowSink| -> [i64; 2] {
            let share = if rate == 0.0 { 0.0 } else { first / rate };
            let left = float_to_i64_node115(amount as f64 * share);
            let right = amount.checked_sub(left).unwrap_or_else(|| {
                sink.report(
                    SpotFeeOverflowSite::SplitResidualSub,
                    OverflowKind::SignedSub,
                );
                amount.saturating_sub(left)
            });
            [left, right]
        };

        if !req.settle {
            return Ok(SpotFeeBreakdown {
                referral: None,
                builder: None,
                debit,
                rebate,
                trial: 0,
                split: split(fee, sink),
            });
        }

        let trial = old_legs.map_or(0, |(prev_first, prev_second)| {
            let diff = native_max((prev_second + prev_first) - rate, 0.0);
            float_to_i64_node115(diff * n).max(0) as u64
        });
        debit += trial;

        let mut builder = req.builder.map(|order| {
            let amount =
                float_to_i64_node115((order.fee_rate as f64 / BUILDER_RATE_DENOM) * n).max(0)
                    as u64;
            debit = debit.checked_add(amount).unwrap_or_else(|| {
                sink.report(
                    SpotFeeOverflowSite::DebitBuilderAdd,
                    OverflowKind::UnsignedAdd,
                );
                u64::MAX
            });
            SpotBuilderCredit {
                shares: order.shares.clone(),
                amount,
                address: order.address,
            }
        });

        let mut remaining = fee;
        let mut referral = None;
        if fee > 0 {
            let reward = builder
                .as_ref()
                .and_then(|b| self.builder_incremental_discount(&b.address, &req.user, req.mode, sink))
                .map_or(0, |r| float_to_i64_node115(r * fee as f64));
            if reward > 0 {
                if let Some(b) = &mut builder {
                    b.amount += reward as u64;
                }
                remaining -= reward;
            } else if let Some(recipient) = self.users.get(&req.user).and_then(|row| row.referrer) {
                let fraction = self.referrer_reward_fraction(&recipient, &req.user, req.mode, sink);
                let amount = float_to_i64_node115(fraction * fee as f64).max(0);
                remaining -= amount;
                referral = Some(SpotReferralCredit {
                    amount: amount as u64,
                    recipient,
                });
            }
        }

        Ok(SpotFeeBreakdown {
            referral,
            builder,
            debit,
            rebate,
            trial,
            split: split(remaining, sink),
        })
    }
}

/// Tagged 21-byte recipient / halt state at `row + 0x78..+0x8d` of a 160-byte fee-group entry,
/// read by `0x3c00900` (`0x3c00ac7..0x3c00b2e`).
///
/// - `tag != 2`: bytes `+0x79..+0x8d` hold a 20-byte recipient [`UserAddress`] copied to output
///   `+0x91..+0xa5` (`+0x90` receives `tag`).
/// - `tag == 2`: byte `+0x79` holds a 1-byte rejection code returned as `Err(Rejected(code))`
///   after `0x3c16680` completes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SpotFeeGroupTarget {
    /// Active group (`tag != 2`, e.g. `0` or `1`) with 20-byte destination at `+0x79..+0x8d`.
    Active { tag: u8, destination: UserAddress },
    /// Halted/rejected group (`tag == 2`) with 1-byte error code at `+0x79`.
    Rejected(u8),
}

/// 160-byte group row stored in `A+0xe8` (`A+0x58 + 0x90`), read by `0x3c11de0` and `0x3c00900`.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct SpotFeeGroupRow {
    /// Multiplier (`+0x70`).
    pub multiplier: f64,
    /// Tagged recipient / halt state (`+0x78..+0x8d`).
    pub target: SpotFeeGroupTarget,
}

/// Spot market fee-routing metadata read by `0x3c11de0`, `0x3c00900`, `0x3d4e450`, and `0x3c07600`.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct SpotFeeMarketConfig {
    /// Spot pairs (`A+0x18/+0x20`): `(base_token, quote_token)`.
    pub pairs: Vec<(u64, u64)>,
    /// Tokens with `SpotPricingMode::Fifth` (`A+0x2f8` / `spot_meta+0x2e8`).
    pub fifth_tokens: BTreeSet<u64>,
    /// Additional classified tokens (`A+0x210` / `A+0x58+0x1b8`).
    pub classified_tokens: BTreeSet<u64>,
    /// `base_token -> group_id` map (`A+0x58`).
    pub token_to_group: BTreeMap<u64, u64>,
    /// `group_id -> group_row` map (`A+0xe8` / `A+0x58+0x90`).
    pub groups: BTreeMap<u64, SpotFeeGroupRow>,
    /// Scale factor (`A+0x1c8` / `A+0x58+0x170`).
    pub scale: f64,
}

/// Error returned by [`SpotFeeMarketConfig::quote_spot_fill_fee`] (`0x3c11de0`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SpotFillFeeError {
    /// `spot_index >= pairs.len()` (`0x3d4e545` / `0x3c11fdf`, `l1/src/spot_meta.rs:590:25`).
    SpotIndexOutOfBounds,
    /// Error from `0x3c16680`.
    Breakdown(SpotFeeError),
}

/// Successful `0xa5`-byte return value of `0x3c00900`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SpotGroupFeePreview {
    pub breakdown: SpotFeeBreakdown,
    pub extra_word: u64,
    pub target_tag: u8,
    pub destination: UserAddress,
}

/// Error returned by [`SpotFeeMarketConfig::quote_spot_group_preview`] (`0x3c00900`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SpotGroupFeeError {
    /// Tag-2 rejection with error code (`4` for missing group, or `[row+0x79]` when
    /// `[row+0x78] == 2` / [`SpotFeeGroupTarget::Rejected`]).
    Rejected(u8),
    /// Error from `0x3c16680`.
    Breakdown(SpotFeeError),
}

impl SpotFeeMarketConfig {
    /// `#115` `0x3c07600(A+0x58, base_token)`: returns `0` if unclassified, `1` if in
    /// `classified_tokens` or in `token_to_group` without a group row, `2` if in both maps.
    pub fn classify_token(&self, base_token: u64) -> u8 {
        if self.classified_tokens.contains(&base_token) {
            return 1;
        }
        let Some(&group_id) = self.token_to_group.get(&base_token) else {
            return 0;
        };
        if self.groups.contains_key(&group_id) {
            2
        } else {
            1
        }
    }

    /// `#115` `0x3d4e450(A+0x10, spot_index)`: selects [`SpotPricingMode`] for `spot_index`.
    pub fn spot_pricing_mode(&self, spot_index: usize) -> Option<SpotPricingMode> {
        let &(base_token, _) = self.pairs.get(spot_index)?;
        if self.fifth_tokens.contains(&base_token) {
            return Some(SpotPricingMode::Fifth);
        }
        if self.classify_token(base_token) != 0 {
            Some(SpotPricingMode::Scaled)
        } else {
            Some(SpotPricingMode::Standard)
        }
    }

    /// `#115` `0x3c11de0`: resolves pricing mode and optional group multiplier for `spot_index`,
    /// then delegates to `0x3c16680`.
    #[allow(clippy::too_many_arguments)]
    pub fn quote_spot_fill_fee(
        &self,
        tracker: &SpotFeeTracker,
        spot_index: usize,
        notional: u64,
        user: UserAddress,
        cross: bool,
        mode: u8,
        settle: bool,
        builder: Option<&SpotBuilderOrder>,
        sink: &mut impl SpotFeeOverflowSink,
    ) -> Result<SpotFeeBreakdown, SpotFillFeeError> {
        let pricing = self
            .spot_pricing_mode(spot_index)
            .ok_or(SpotFillFeeError::SpotIndexOutOfBounds)?;
        let base_token = self.pairs[spot_index].0;
        let multiplier = self
            .token_to_group
            .get(&base_token)
            .and_then(|group_id| self.groups.get(group_id))
            .map(|row| row.multiplier);
        let req = SpotFeeRequest {
            multiplier,
            scale: self.scale,
            settle,
            pricing,
            notional,
            builder,
            user,
            cross,
            mode,
        };
        tracker
            .spot_fee_breakdown(&req, sink)
            .map_err(SpotFillFeeError::Breakdown)
    }

    /// `#115` `0x3c00900`: previews a scaled cross spot fee for `group_id` via `0x3c16680`
    /// (`settle = false`, `pricing = Scaled`, `cross = true`, `builder = None`).
    ///
    /// Missing groups reject immediately with `Rejected(4)`. Present groups execute `0x3c16680`
    /// first (preserving any volume overflow reports or `NegativeNotional` error), then reject
    /// with `Rejected(code)` when `row.target` is [`SpotFeeGroupTarget::Rejected`] (or
    /// `[row+0x78] == 2` in an [`SpotFeeGroupTarget::Active`] value, returning `destination[0]`).
    #[allow(clippy::too_many_arguments)]
    pub fn quote_spot_group_preview(
        &self,
        tracker: &SpotFeeTracker,
        group_id: u64,
        extra_word: u64,
        notional: u64,
        user: UserAddress,
        mode: u8,
        sink: &mut impl SpotFeeOverflowSink,
    ) -> Result<SpotGroupFeePreview, SpotGroupFeeError> {
        let Some(&row) = self.groups.get(&group_id) else {
            return Err(SpotGroupFeeError::Rejected(CALLER_MISSING_GROUP_ERR));
        };
        let req = SpotFeeRequest {
            multiplier: Some(row.multiplier),
            scale: self.scale,
            settle: false,
            pricing: SpotPricingMode::Scaled,
            notional,
            builder: None,
            user,
            cross: true,
            mode,
        };
        let breakdown = tracker
            .spot_fee_breakdown(&req, sink)
            .map_err(SpotGroupFeeError::Breakdown)?;
        match row.target {
            SpotFeeGroupTarget::Rejected(code) => Err(SpotGroupFeeError::Rejected(code)),
            SpotFeeGroupTarget::Active {
                tag: CALLER_HALTED_GROUP_STATUS,
                destination,
            } => Err(SpotGroupFeeError::Rejected(destination[0])),
            SpotFeeGroupTarget::Active { tag, destination } => Ok(SpotGroupFeePreview {
                breakdown,
                extra_word,
                target_tag: tag,
                destination,
            }),
        }
    }
}
