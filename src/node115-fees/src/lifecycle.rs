//! Node #115 `FeeTracker` referral, reward-claiming, fee-trial, and builder-cap
//! lifecycle (`l1/src/fees/fees.rs`).
//!
//! Grounded directly in Linux x86-64 node #115 `.text` FDEs:
//! - `0x3c17390..0x3c17590` (512 B): `active_referral_discount` (`$25M` RawVlm cutoff)
//! - `0x3c17590..0x3c17fb9` (2,601 B): `set_referrer` (`0xa2`/`0xa3`/`0xa5`/`0xa6`, bucket refresh `max(custom, 1000)`)
//! - `0x3c17fc0..0x3c18252` (658 B): `claim_rewards` (`$1.00` / `100_000_000` wei threshold, `0xaa`/`0xab`)
//! - `0x3c18390..0x3c18a7e` (1,774 B): `start_fee_trial` (`0x149..0x14d`, 90d cooldown `0x5a`, 14d duration `0x0e`)
//! - `0x3c1a510..0x3c1ae41` (2,353 B): `approve_builder_fee` (pre-write count > 10 `0xa`, `0x13c`)

use std::collections::{BTreeMap, BTreeSet};
use std::num::NonZeroU32;

use crate::UserAddress;
use crate::selection::{FeeState, StakeRow, current_state, stake_discount};
use crate::tiers::{BaseFeeRates, BuilderFeeError, BuilderFeeRegistry, FeeSchedule};

/// Right-shifted cumulative `RawVlm` cutoff in `0x3c17560..0x3c1756b`:
/// `shr r13, 8; cmp r13, 0x9502f8; ja return_zero`.
/// Equivalently, `cum_raw_vlm < (0x9502f8 + 1) << 8 = 2_500_000_000` (`$25,000,000.00` in `$0.01` units).
pub const REFERRAL_DISCOUNT_VLM_CAP_SHIFTED: u64 = 0x0095_02f8;
pub const REFERRAL_DISCOUNT_VLM_CAP_RAW: u64 = (REFERRAL_DISCOUNT_VLM_CAP_SHIFTED + 1) << 8;

/// Right-shifted cumulative `RawVlm` cutoff in `0x3c15a11..0x3c15a21`:
/// `shr r15, 0xb; cmp r15, 0x2e90edc; ja return_zero`.
/// Equivalently, `cum_raw_vlm < (0x2e90edc + 1) << 11 = 100_000_000_000` (`$1,000,000,000.00` in `$0.01` units).
pub const REFERRER_REWARD_VLM_CAP_SHIFTED: u64 = 0x02e9_0edc;
pub const REFERRER_REWARD_VLM_CAP_RAW: u64 = (REFERRER_REWARD_VLM_CAP_SHIFTED + 1) << 11;

/// Minimum cumulative `RawVlm` required for non-admin referral code creation in `0x3c1961a`
/// (`cmp rbx, 0xf4240` = `1_000_000` = `$10,000.00` in `$0.01` units).
pub const REGISTER_REFERRER_MIN_VLM_RAW: u64 = 1_000_000;

/// Maximum referral code byte length enforced in `0x3c193fc` & `0x3c19636` (`cmp r12, 0x64` = `100`).
pub const MAX_REFERRAL_CODE_LEN: usize = 100;

/// Two zero-fee system addresses checked via SIMD `pcmpeqb` in `0x3c154ee`, `0x3c15bf1`, and `0x3c18267`
/// (`.rodata` `0x453b70` for `[0xff; 20]` and `0x4543c0`/`0x455bb0` for `[0xfe; 20]`).
pub const ZERO_FEE_SYSTEM_ADDRESSES: [UserAddress; 2] = [[0xff; 20], [0xfe; 20]];

/// Returns `true` when `user` is one of node #115's two zero-fee system addresses.
#[inline]
#[must_use]
pub const fn is_zero_fee_system_address(user: &UserAddress) -> bool {
    let mut all_ff = true;
    let mut all_fe = true;
    let mut i = 0;
    while i < 20 {
        if user[i] != 0xff {
            all_ff = false;
        }
        if user[i] != 0xfe {
            all_fe = false;
        }
        i += 1;
    }
    all_ff || all_fe
}

/// Default referrals per refresh bucket in `0x3c17ab9..0x3c17ac4` (`cmp rax, 0x3e9; mov ebx, 0x3e8; cmovae`).
pub const DEFAULT_REFERRALS_PER_BUCKET: u64 = 1_000;

/// Minimum USDC-equivalent reward threshold in `0x3c1811e` (`mov edi, 0x5f5e100` = `100_000_000` = `$1.00` in `1e-8` wei).
pub const CLAIM_REWARD_MIN_USDC_WEI: u64 = 100_000_000;

/// Cooldown after previous fee trial end date in `0x3c186bb` (`mov esi, 0x5a` = 90 days).
pub const FEE_TRIAL_COOLDOWN_DAYS: u32 = 90;

/// Duration of a newly started fee trial in `0x3c186d4` (`mov esi, 0xe` = 14 days).
pub const FEE_TRIAL_DURATION_DAYS: u32 = 14;

/// Largest reachable count from empty. The writer accepts a pre-write count
/// of ten (unsigned JA at 0x3c1a60f), so a new key can become entry eleven.
pub const MAX_APPROVED_BUILDERS: usize = 11;

/// Exact `UserError` / `Result` `u16` discriminants from master jump table `0x7d8c1c` (`0x46ef710`).
pub const ERR_SELF_REFER: u16 = 0x00a2;
pub const ERR_REFERRER_ALREADY_SET: u16 = 0x00a3;
pub const ERR_REFERRAL_CODE_TOO_LONG: u16 = 0x00a4;
pub const ERR_NO_MORE_REFERRALS: u16 = 0x00a5;
pub const ERR_REFERRAL_CODE_NOT_REGISTERED: u16 = 0x00a6;
pub const ERR_REFERRAL_CODE_ALREADY_TAKEN: u16 = 0x00a7;
pub const ERR_REFERRER_CODE_ALREADY_REGISTERED: u16 = 0x00a8;
pub const ERR_REFERRAL_INSUFFICIENT_VOLUME: u16 = 0x00a9;
pub const ERR_NO_REWARDS_TO_CLAIM: u16 = 0x00aa;
pub const ERR_REWARD_TOO_SMALL: u16 = 0x00ab;
pub const ERR_TOO_MANY_BUILDERS: u16 = 0x013c;
pub const ERR_TRIAL_ALREADY_STARTED: u16 = 0x0149;
pub const ERR_TRIAL_RATE_NOT_FOUND: u16 = 0x014a;
pub const ERR_TRIAL_RATES_ALREADY_MET: u16 = 0x014b;
pub const ERR_TRIAL_ENDED_TOO_RECENTLY: u16 = 0x014c;
pub const ERR_TRIALS_DISABLED: u16 = 0x014d;
pub const OK_STATUS_WORD: u16 = 0x01a2;

/// Errors emitted by `FeeLifecycleTracker`, each mapped to its exact node #115 `u16` discriminant.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FeeLifecycleError {
    CannotSelfRefer,
    ReferrerAlreadySet,
    ReferralCodeTooLong,
    NoMoreReferralsInBucket,
    ReferralCodeNotRegistered,
    ReferralCodeAlreadyTaken,
    ReferrerAlreadyRegisteredCode,
    InsufficientVolumeForReferralCode,
    NoRewardsToClaim,
    RewardTooSmallToClaim,
    InsufficientBuilderBalance,
    TooManyBuildersApproved,
    BuilderFee(BuilderFeeError),
    FeeTrialAlreadyStarted,
    FeeTrialRateNotFound,
    FeeTrialRatesAlreadyMet,
    FeeTrialEndedTooRecently,
    FeeTrialsDisabled,
}

impl FeeLifecycleError {
    /// Returns the node #115 `UserError` discriminant (`0x7d8c1c`) when directly mapped.
    #[must_use]
    pub const fn status_word(self) -> Option<u16> {
        match self {
            Self::CannotSelfRefer => Some(ERR_SELF_REFER),
            Self::ReferrerAlreadySet => Some(ERR_REFERRER_ALREADY_SET),
            Self::ReferralCodeTooLong => Some(ERR_REFERRAL_CODE_TOO_LONG),
            Self::NoMoreReferralsInBucket => Some(ERR_NO_MORE_REFERRALS),
            Self::ReferralCodeNotRegistered => Some(ERR_REFERRAL_CODE_NOT_REGISTERED),
            Self::ReferralCodeAlreadyTaken => Some(ERR_REFERRAL_CODE_ALREADY_TAKEN),
            Self::ReferrerAlreadyRegisteredCode => Some(ERR_REFERRER_CODE_ALREADY_REGISTERED),
            Self::InsufficientVolumeForReferralCode => Some(ERR_REFERRAL_INSUFFICIENT_VOLUME),
            Self::NoRewardsToClaim => Some(ERR_NO_REWARDS_TO_CLAIM),
            Self::RewardTooSmallToClaim => Some(ERR_REWARD_TOO_SMALL),
            Self::InsufficientBuilderBalance => Some(0x138),
            Self::TooManyBuildersApproved => Some(ERR_TOO_MANY_BUILDERS),
            Self::BuilderFee(_) => None,
            Self::FeeTrialAlreadyStarted => Some(ERR_TRIAL_ALREADY_STARTED),
            Self::FeeTrialRateNotFound => Some(ERR_TRIAL_RATE_NOT_FOUND),
            Self::FeeTrialRatesAlreadyMet => Some(ERR_TRIAL_RATES_ALREADY_MET),
            Self::FeeTrialEndedTooRecently => Some(ERR_TRIAL_ENDED_TOO_RECENTLY),
            Self::FeeTrialsDisabled => Some(ERR_TRIALS_DISABLED),
        }
    }
}

/// Snapshot returned by `FeeLifecycleTracker::user_fee_state` (`0x3c18260..0x3c18389`).
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct UserFeeStateSnapshot {
    pub rates: BaseFeeRates,
    pub fee_scale: f64,
    pub active_trial: Option<ActiveFeeTrial>,
}

/// Per-referrer bucket quota state (`0x3c17a8e..0x3c17aeb`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReferrerBucketState {
    pub referrer: UserAddress,
    pub last_bucket: u64,
    pub remaining_in_bucket: u64,
    pub custom_bucket_limit: u64,
    pub referred_users: BTreeSet<UserAddress>,
}

/// Per-token referral volume and reward ledger entry (`0x38`-byte entry in `0x3c174f0` & `0x3c18104`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct UserRewardEntry {
    pub cum_raw_vlm: u64,
    pub unclaimed_rewards: u64,
    pub claimed_rewards: u64,
}

/// The trial part of a user's fee record as `0x3c188b0..0x3c18a46` writes it: the record's
/// rates (`+0x08`), the unadjusted request (`+0x30`), the rates it replaced (`+0x50`) and the
/// end day (`+0x70`).
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct ActiveFeeTrial {
    pub effective_rates: BaseFeeRates,
    pub requested_rates: BaseFeeRates,
    pub previous_rates: BaseFeeRates,
    pub end_day: u32,
}

impl ActiveFeeTrial {
    /// Reads the trial part of `state`; `None` without a trial date.
    #[must_use]
    pub fn from_record(state: &FeeState) -> Option<Self> {
        let (end, [r0, r1, r2, r3, p0, p1, p2, p3]) = state.trial?;
        Some(Self {
            effective_rates: rates_from(state.rates),
            requested_rates: rates_from([r0, r1, r2, r3]),
            previous_rates: rates_from([p0, p1, p2, p3]),
            end_day: end.get(),
        })
    }
}

fn lanes(rates: BaseFeeRates) -> [f64; 4] {
    [
        rates.perp_cross,
        rates.perp_add,
        rates.spot_cross,
        rates.spot_add,
    ]
}

fn rates_from([perp_cross, perp_add, spot_cross, spot_add]: [f64; 4]) -> BaseFeeRates {
    BaseFeeRates {
        perp_cross,
        perp_add,
        spot_cross,
        spot_add,
    }
}

/// Per-user referral, reward, and trial state tracked by `FeeLifecycleTracker`.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct UserFeeLifecycleState {
    pub referrer: Option<UserAddress>,
    pub token_states: BTreeMap<usize, UserRewardEntry>,
    /// Day checked by the 90-day cooldown (`+0xc0`, read at `0x3c186b1`).
    pub last_trial_end_day: Option<u32>,
    /// Active fee record of the shared map entry (`byte [entry] = 1`, record at `+0x08..+0x80`),
    /// written by the daily selection at `0x54c8213..0x54c827f` and by
    /// [`FeeLifecycleTracker::start_fee_trial`] (`0x3c188b0..0x3c18a46`). A trial is the
    /// record's trial part, so a record written without one ends it. `None` while the entry
    /// is absent or inactive.
    pub fee_state: Option<FeeState>,
}

impl UserFeeLifecycleState {
    /// Saturating sum of `cum_raw_vlm` across all token reward entries (`0x3c159a0`, `0x3c174f0`, `0x3c195d0`).
    #[must_use]
    pub fn total_cum_raw_vlm(&self) -> u64 {
        let mut total: u64 = 0;
        for entry in self.token_states.values() {
            total = total.saturating_add(entry.cum_raw_vlm);
        }
        total
    }
}

/// Node #115 `FeeTracker` lifecycle coordinator for referrals, rewards, trials, and builder caps.
#[derive(Clone, Debug, PartialEq)]
pub struct FeeLifecycleTracker {
    pub schedule: FeeSchedule,
    pub referral_bucket_millis: u64,
    pub trials_disabled: bool,
    pub code_to_referrer: BTreeMap<String, ReferrerBucketState>,
    pub user_states: BTreeMap<UserAddress, UserFeeLifecycleState>,
}

impl FeeLifecycleTracker {
    /// Creates a new tracker with the given fee schedule and referral bucket window (in ms).
    #[must_use]
    pub fn new(schedule: FeeSchedule, referral_bucket_millis: u64) -> Self {
        Self {
            schedule,
            referral_bucket_millis: referral_bucket_millis.max(1),
            trials_disabled: false,
            code_to_referrer: BTreeMap::new(),
            user_states: BTreeMap::new(),
        }
    }

    /// Registers a referral code owned by `referrer`.
    ///
    /// The fresh record starts with zero remaining quota in bucket 0, matching
    /// native `0x3c193d0` (`RE-010-node115-referral-code-source`: "a referrer
    /// record with the owned code, empty history, zero remaining quota, zero
    /// bucket and supplied configured quota"). The `max(custom, 1000)` refresh
    /// happens on the first `set_referrer` in a later bucket, not here.
    pub fn register_referrer_code(
        &mut self,
        code: impl Into<String>,
        referrer: UserAddress,
        custom_bucket_limit: u64,
    ) {
        self.code_to_referrer.insert(
            code.into(),
            ReferrerBucketState {
                referrer,
                last_bucket: 0,
                remaining_in_bucket: 0,
                custom_bucket_limit,
                referred_users: BTreeSet::new(),
            },
        );
    }

    /// `FeeTracker::active_referral_discount` (`0x3c17390..0x3c17590`, 512 B).
    ///
    /// Returns `schedule.referral_discount` iff the user has a referrer set and their
    /// saturating sum of per-token `cum_raw_vlm` satisfies `(sum >> 8) <= 0x9502f8`
    /// (i.e., `sum < 2_500_000_000` = `$25,000,000.00`).
    #[must_use]
    pub fn active_referral_discount(&self, user: &UserAddress) -> f64 {
        let Some(state) = self.user_states.get(user) else {
            return 0.0;
        };
        if state.referrer.is_none() {
            return 0.0;
        }
        let mut total: u64 = 0;
        for entry in state.token_states.values() {
            total = total.saturating_add(entry.cum_raw_vlm);
        }
        if (total >> 8) > REFERRAL_DISCOUNT_VLM_CAP_SHIFTED {
            0.0
        } else {
            self.schedule.referral_discount
        }
    }

    /// `FeeTracker::set_referrer` (`0x3c17590..0x3c17fb9`, 2,601 B).
    ///
    /// Enforces code registration (`0xa6`), non-self-referral (`0xa2`), one-time binding
    /// (`0xa3`), and per-bucket refresh quota `max(custom_bucket_limit, 1000)` (`0xa5`).
    pub fn set_referrer(
        &mut self,
        user: UserAddress,
        code: &str,
        now_millis: u64,
    ) -> Result<(), FeeLifecycleError> {
        let Some(bucket_state) = self.code_to_referrer.get_mut(code) else {
            return Err(FeeLifecycleError::ReferralCodeNotRegistered);
        };
        if bucket_state.referrer == user {
            return Err(FeeLifecycleError::CannotSelfRefer);
        }
        if self
            .user_states
            .get(&user)
            .and_then(|s| s.referrer)
            .is_some()
        {
            return Err(FeeLifecycleError::ReferrerAlreadySet);
        }

        let cur_bucket = now_millis / self.referral_bucket_millis;
        if cur_bucket != bucket_state.last_bucket {
            bucket_state.last_bucket = cur_bucket;
            bucket_state.remaining_in_bucket = bucket_state
                .custom_bucket_limit
                .max(DEFAULT_REFERRALS_PER_BUCKET);
        }
        if bucket_state.remaining_in_bucket == 0 {
            return Err(FeeLifecycleError::NoMoreReferralsInBucket);
        }
        bucket_state.remaining_in_bucket -= 1;
        let referrer = bucket_state.referrer;
        bucket_state.referred_users.insert(user);

        let user_state = self.user_states.entry(user).or_default();
        user_state.referrer = Some(referrer);
        Ok(())
    }

    /// `FeeTracker::claim_rewards` (`0x3c17fc0..0x3c18252`, 658 B).
    ///
    /// For each token with `unclaimed_rewards > 0`, calls `min_claim_wei_for_token(token, 100_000_000)`
    /// (corresponding to `0x4217e60` converting `$1.00` = `0x5f5e100` USDC wei into token wei).
    /// Tokens meeting `unclaimed_rewards >= min_wei` are zeroed, saturating-added to
    /// `claimed_rewards`, and returned. If no token qualifies, returns `RewardTooSmallToClaim`
    /// (`0xab`) if any token had positive dust below `$1.00`, otherwise `NoRewardsToClaim` (`0xaa`).
    pub fn claim_rewards<F>(
        &mut self,
        user: &UserAddress,
        mut min_claim_wei_for_token: F,
    ) -> Result<Vec<(usize, u64)>, FeeLifecycleError>
    where
        F: FnMut(usize, u64) -> Option<u64>,
    {
        let Some(state) = self.user_states.get_mut(user) else {
            return Err(FeeLifecycleError::NoRewardsToClaim);
        };
        let mut claimed_out = Vec::new();
        let mut saw_positive_unclaimed = false;

        for (&token, entry) in &mut state.token_states {
            let unclaimed = entry.unclaimed_rewards;
            if unclaimed == 0 {
                continue;
            }
            saw_positive_unclaimed = true;
            let Some(min_wei) = min_claim_wei_for_token(token, CLAIM_REWARD_MIN_USDC_WEI) else {
                continue;
            };
            if unclaimed >= min_wei {
                entry.unclaimed_rewards = 0;
                entry.claimed_rewards = entry.claimed_rewards.saturating_add(unclaimed);
                claimed_out.push((token, unclaimed));
            }
        }

        if claimed_out.is_empty() {
            if saw_positive_unclaimed {
                Err(FeeLifecycleError::RewardTooSmallToClaim)
            } else {
                Err(FeeLifecycleError::NoRewardsToClaim)
            }
        } else {
            Ok(claimed_out)
        }
    }

    /// Checks whether `requested` matches an exact VIP tier (`0x3c1854d..0x3c18587`) or a
    /// `(vip.cross, mm.add, vip.spot_cross, mm.add)` combination (`0x3c1863b..0x3c1867d`).
    #[must_use]
    pub fn is_valid_trial_rate_tuple(&self, requested: BaseFeeRates) -> bool {
        let mut cross_pair_matched = false;
        for vip in &self.schedule.vip_tiers {
            if vip.cross == requested.perp_cross && vip.spot_cross == requested.spot_cross {
                cross_pair_matched = true;
                if vip.add == requested.perp_add && vip.spot_add == requested.spot_add {
                    return true;
                }
            }
        }
        if !cross_pair_matched {
            return false;
        }
        self.schedule
            .mm_tiers
            .iter()
            .any(|mm| mm.add == requested.perp_add && mm.add == requested.spot_add)
    }

    /// `FeeTracker::start_fee_trial` (`0x3c18390..0x3c18a7e`, 1,774 B).
    ///
    /// The caller's record is read as `0x3c18437..0x3c184b3` reads it: a stored record's
    /// rates, level, trial date and factor (`+0x78` at `0x3c18471`); without one the base
    /// rates, level 0 and factor 1.0 (`0x4592b0`, loaded at `0x3c1849d`); zero rates and
    /// factor for the two special users. Gate order:
    /// 1. `trials_disabled` -> `FeeTrialsDisabled` (`0x14d`)
    /// 2. a trial date in the record -> `FeeTrialAlreadyStarted` (`0x149`)
    /// 3. requested 4-rate tuple must exist in `vip_tiers` or `(vip.cross, mm.add)` -> `FeeTrialRateNotFound` (`0x14a`)
    /// 4. if `last_trial_end_day` is set and `last_trial_end_day + 90 > cur_day` -> `FeeTrialEndedTooRecently` (`0x14c`)
    /// 5. the record's level selects the stake discount with the scan of [`stake_discount`]
    ///    (`0x3c18708..0x3c1874f`), which scales strictly positive requested rates
    ///    (`0x3c18764..0x3c187ad`); no lane with `current - adjusted > 0` ->
    ///    `FeeTrialRatesAlreadyMet` (`0x14b`)
    /// 6. each linked user and then `user` receive the same record (`0x3c188b0..0x3c18a46`):
    ///    per lane the lower of the current and adjusted rate (the adjusted one on a tie, the
    ///    current one when the adjusted rate is NaN, `0x3c187f9..0x3c18838`), the current
    ///    level, the request (`+0x30`), the current rates (`+0x50`), the end day
    ///    `cur_day + 14` (`+0x70`) and the current factor (`+0x78`, stored at `0x3c18916` and
    ///    `0x3c18a46`).
    ///
    /// Day counts stand in for the packed dates at `+0x70` and `+0xc0`.
    pub fn start_fee_trial(
        &mut self,
        user: UserAddress,
        requested: BaseFeeRates,
        cur_day: u32,
        linked_users: &[UserAddress],
    ) -> Result<ActiveFeeTrial, FeeLifecycleError> {
        let current = self.current_record(&user);
        if self.trials_disabled {
            return Err(FeeLifecycleError::FeeTrialsDisabled);
        }
        if current.trial.is_some() {
            return Err(FeeLifecycleError::FeeTrialAlreadyStarted);
        }
        if !self.is_valid_trial_rate_tuple(requested) {
            return Err(FeeLifecycleError::FeeTrialRateNotFound);
        }
        if let Some(last_end) = self
            .user_states
            .get(&user)
            .and_then(|s| s.last_trial_end_day)
            && last_end.saturating_add(FEE_TRIAL_COOLDOWN_DAYS) > cur_day
        {
            return Err(FeeLifecycleError::FeeTrialEndedTooRecently);
        }

        let stake: Vec<StakeRow> = self
            .schedule
            .stake_discount_tiers
            .iter()
            .map(|tier| StakeRow {
                bps_of_max_supply_staked: tier.bps_of_max_supply_staked,
                discount: tier.discount,
            })
            .collect();
        let multiplier = 1.0 - stake_discount(&stake, current.level);
        let requested = lanes(requested);
        let adjusted = requested.map(|rate| if rate > 0.0 { rate * multiplier } else { rate });
        if !(0..4).any(|i| current.rates[i] - adjusted[i] > 0.0) {
            return Err(FeeLifecycleError::FeeTrialRatesAlreadyMet);
        }

        let mut rates = current.rates;
        for (rate, next) in rates.iter_mut().zip(adjusted) {
            if !(next.is_nan() || *rate < next) {
                *rate = next;
            }
        }
        let mut words = [0.0; 8];
        words[..4].copy_from_slice(&requested);
        words[4..].copy_from_slice(&current.rates);
        // At least 14, so never the zero date of a record without a trial.
        let end =
            NonZeroU32::MIN.saturating_add(cur_day.saturating_add(FEE_TRIAL_DURATION_DAYS - 1));
        let record = FeeState {
            rates,
            level: current.level,
            trial: Some((end, words)),
            factor: current.factor,
        };
        for &target in linked_users.iter().chain(core::iter::once(&user)) {
            self.user_states.entry(target).or_default().fee_state = Some(record);
        }
        Ok(ActiveFeeTrial {
            effective_rates: rates_from(rates),
            requested_rates: rates_from(requested),
            previous_rates: rates_from(current.rates),
            end_day: end.get(),
        })
    }

    /// Ends a user's trial when `cur_day >= end_day`, recording `last_trial_end_day`.
    /// Not re-derived from #115, whose expiry path is unmapped: the model restores the rates
    /// the trial replaced (`+0x50`) and keeps the record's level and factor.
    pub fn expire_trial_if_due(&mut self, user: &UserAddress, cur_day: u32) -> bool {
        let Some(state) = self.user_states.get_mut(user) else {
            return false;
        };
        let Some(record) = state.fee_state.as_mut() else {
            return false;
        };
        let Some((end, words)) = record.trial else {
            return false;
        };
        if cur_day < end.get() {
            return false;
        }
        record.rates.copy_from_slice(&words[4..]);
        record.trial = None;
        state.last_trial_end_day = Some(end.get());
        true
    }

    /// Evaluates `FeeTracker::active_staking_discount` (`0x3c154d0..0x3c15802`).
    /// Zero-fee system addresses (`[0xff; 20]`, `[0xfe; 20]`) are treated as `staked_bps = 0.0`.
    #[must_use]
    pub fn active_staking_discount(&self, user: &UserAddress, staked_bps: f64) -> f64 {
        let effective_bps = if is_zero_fee_system_address(user) {
            0.0
        } else {
            staked_bps
        };
        let mut discount = 0.0_f64;
        for tier in &self.schedule.stake_discount_tiers {
            if effective_bps >= tier.bps_of_max_supply_staked {
                discount = tier.discount;
            } else {
                break;
            }
        }
        discount
    }

    /// Evaluates `FeeTracker::referrer_reward_fraction` (`0x3c15810..0x3c15b93`).
    /// - Returns `0.0` once `referred_user`'s cumulative `RawVlm` satisfies
    ///   `(cum >> 11) > 0x2e90edc` (`cum >= 100_000_000_000`, `$1,000,000,000.00`).
    /// - On spot (`is_spot == true`), returns `self.schedule.referrer_keep`.
    /// - On perp (`is_spot == false`), returns
    ///   `max(0.0, user_fee_scale * (referrer_stake_discount - user_stake_discount))`.
    #[must_use]
    pub fn referrer_reward_fraction(
        &self,
        referrer: &UserAddress,
        referred_user: &UserAddress,
        referrer_staked_bps: f64,
        user_staked_bps: f64,
        user_fee_scale: f64,
        is_spot: bool,
    ) -> f64 {
        let cum_raw_vlm = self
            .user_states
            .get(referred_user)
            .map(UserFeeLifecycleState::total_cum_raw_vlm)
            .unwrap_or(0);
        if (cum_raw_vlm >> 11) > REFERRER_REWARD_VLM_CAP_SHIFTED {
            return 0.0;
        }
        if is_spot {
            return self.schedule.referrer_keep;
        }
        let ref_disc = self.active_staking_discount(referrer, referrer_staked_bps);
        if ref_disc <= 0.0 {
            return 0.0;
        }
        let user_disc = self.active_staking_discount(referred_user, user_staked_bps);
        (user_fee_scale * (ref_disc - user_disc)).max(0.0)
    }

    /// Evaluates `FeeTracker::user_fee_state` (`0x3c18260..0x3c18389`) through
    /// [`current_state`].
    /// - Zero-fee system addresses (`[0xff; 20]`, `[0xfe; 20]`) return zero rates and
    ///   `fee_scale = 0.0`, even when an entry exists.
    /// - An active record (`fee_state`) is returned as stored: its rates and its factor as
    ///   `fee_scale` (`0x3c182d3..0x3c1837e`; interpreted in
    ///   `RE-004-node115-fee-tier-selection-115/reader.py`). A trial record reports the trial
    ///   rates with the factor [`Self::start_fee_trial`] kept, and its trial part as
    ///   `active_trial`.
    /// - Otherwise users return `self.schedule.rates` with `fee_scale = 1.0`.
    ///
    /// Rate lanes 0 and 1 are cross and add (quote input `+0x3c`); lanes 2 and 3 are taken as
    /// spot cross and add from the base-rate field order.
    #[must_use]
    pub fn user_fee_state(&self, user: &UserAddress) -> UserFeeStateSnapshot {
        let state = self.current_record(user);
        UserFeeStateSnapshot {
            rates: rates_from(state.rates),
            fee_scale: state.factor,
            active_trial: ActiveFeeTrial::from_record(&state),
        }
    }

    /// The record `0x3c18260` and `0x3c18390` read for `user` (see [`current_state`]).
    fn current_record(&self, user: &UserAddress) -> FeeState {
        current_state(
            lanes(self.schedule.rates),
            user,
            self.user_states
                .get(user)
                .and_then(|s| s.fee_state.as_ref()),
        )
    }

    /// Applies one selected record as the daily driver does at `0x54c8213..0x54c827f`: the
    /// entry becomes active and holds the record. The change test and tag filtering stay with
    /// the caller (see [`crate::selection::FeeStateMap::update`]).
    pub fn record_fee_state(&mut self, user: UserAddress, state: FeeState) {
        self.user_states.entry(user).or_default().fee_state = Some(state);
    }

    /// Registration mode of `FeeTracker::register_referrer` (`0x3c193d0`) with configured quota
    /// zero, as the normal registration wrapper `0x285c730` calls it; `is_admin` selects the
    /// modify mode (a nonzero mode byte) instead. See [`Self::register_referrer`].
    pub fn create_referral_code(
        &mut self,
        user: UserAddress,
        code: &str,
        is_admin: bool,
    ) -> Result<(), FeeLifecycleError> {
        self.register_referrer(user, code, 0, is_admin)
    }

    /// `FeeTracker::register_referrer` (`0x3c193d0..0x3c1a24b`) on this tracker's code-keyed
    /// state, as interpreted in `RE-004-i3913-register-referrer-emulation`:
    /// - Register mode (`modify == false`) requires the saturating `RawVlm` sum
    ///   `>= 1_000_000` (`0x3c1961a`) -> `0xa9`, checked before the length.
    /// - Both modes require `code.len() <= 100` bytes -> `0xa4`.
    /// - A user with a record: register mode -> `0xa8`; modify mode -> `0xa7` if the code is
    ///   owned by another user, otherwise the record moves to the new code, its configured quota
    ///   (`+0x48`) becomes `quota`, its bucket (`+0x40`) resets to 0, and its remaining quota
    ///   (`+0x38`) and referred users are kept (`0x3c1a104..0x3c1a114`).
    /// - A user without a record: an occupied code -> `0xa7`; otherwise a fresh record with
    ///   zero remaining quota, bucket 0 and `quota`.
    ///
    /// This state holds one record per code, so a user's record is the code it owns. States
    /// where the native code index and referrer records disagree cannot be represented here.
    pub fn register_referrer(
        &mut self,
        user: UserAddress,
        code: &str,
        quota: u64,
        modify: bool,
    ) -> Result<(), FeeLifecycleError> {
        if !modify {
            let cum_raw_vlm = self
                .user_states
                .get(&user)
                .map_or(0, UserFeeLifecycleState::total_cum_raw_vlm);
            if cum_raw_vlm < REGISTER_REFERRER_MIN_VLM_RAW {
                return Err(FeeLifecycleError::InsufficientVolumeForReferralCode);
            }
        }
        if code.len() > MAX_REFERRAL_CODE_LEN {
            return Err(FeeLifecycleError::ReferralCodeTooLong);
        }
        let owned = self
            .code_to_referrer
            .iter()
            .find(|(_, state)| state.referrer == user)
            .map(|(old, _)| old.clone());
        let Some(old) = owned else {
            if self.code_to_referrer.contains_key(code) {
                return Err(FeeLifecycleError::ReferralCodeAlreadyTaken);
            }
            self.register_referrer_code(code, user, quota);
            return Ok(());
        };
        if !modify {
            return Err(FeeLifecycleError::ReferrerAlreadyRegisteredCode);
        }
        if self
            .code_to_referrer
            .get(code)
            .is_some_and(|state| state.referrer != user)
        {
            return Err(FeeLifecycleError::ReferralCodeAlreadyTaken);
        }
        let Some(mut state) = self.code_to_referrer.remove(&old) else {
            unreachable!("the owned code was found above");
        };
        state.custom_bucket_limit = quota;
        state.last_bucket = 0;
        self.code_to_referrer.insert(code.to_owned(), state);
        Ok(())
    }
}

/// At 0x3c1a5f4 zero bypasses the count check. All nonzero writes,
/// including replacements, pass the same guard before builder lookup.
pub fn approve_builder_fee_capped(
    registry: &mut BuilderFeeRegistry,
    user: UserAddress,
    builder: UserAddress,
    max_fee_rate: f64,
) -> Result<(), FeeLifecycleError> {
    if max_fee_rate != 0.0
        && registry
            .approvals
            .range((user, [0; 20])..=(user, [u8::MAX; 20]))
            .nth(MAX_APPROVED_BUILDERS - 1)
            .is_some()
    {
        return Err(FeeLifecycleError::TooManyBuildersApproved);
    }
    registry
        .approve(user, builder, max_fee_rate)
        .map_err(FeeLifecycleError::BuilderFee)
}
