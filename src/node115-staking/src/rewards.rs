#![forbid(unsafe_code)]

//! Node #115 `CStaking` reward emission curve, periodic bucket guards, reserve-capped
//! staging, commission/pro-rata distribution, and asymmetric 0.99 staking decay.
//!
//! Anchored to Linux x86-64 node #115 (`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`):
//! - `0x3c38360..0x3c3854e` (494 B): `reward_rate_per_step` (inverse-sqrt quadratic APR curve)
//! - `0x3c3f780..0x3c403f7` (3,191 B): periodic bucket dispatcher (`c_staking_stage_reward`,
//!   `c_staking_distribute_staged_rewards`, `decay_staking`)
//! - `0x422c320..0x422c95f` (1,599 B) + `0x3d66500..0x3d66a5d` (1,373 B): reserve-capped
//!   per-validator reward staging
//! - `0x422abf0..0x422c320` (5,936 B): commission (`0.0001` bps, `<= 1.01` guard) and
//!   pro-rata delegator distribution (`0.0 <= share <= 1.01` guard)
//! - `0x422a630..0x422abe5` (1,461 B): asymmetric `0.99` staking-tier decay

use crate::snapshot::{history::StakeHistory, membership::StakeRow};
use std::collections::{BTreeMap, BTreeSet};

/// `.rodata 0x459058` (`0x417e187e00000000`): 365.25 days in seconds (`31,557,600.0`).
pub const SECONDS_PER_YEAR: f64 = 31_557_600.0;
/// `.rodata 0x459a60` (`0x408f400000000000`): milliseconds per second (`1,000.0`).
pub const MS_PER_SECOND: f64 = 1_000.0;
/// `.rodata 0x4596b0` (`0x3f8eb851eb851eb8`): inverse-sqrt emission floor & numerator (`0.015`).
pub const EMISSION_BASE_FACTOR: f64 = 0.015;
/// `.rodata 0x459420` (`0xbfe0000000000000`): quadratic damping coefficient (`-0.5`).
pub const EMISSION_QUADRATIC_COEFF: f64 = -0.5;
/// `.rodata 0x459b50` (`0x3f1a36e2eb1c432d`): basis-point scale (`1e-4 = 0.0001`).
pub const COMMISSION_BPS_SCALE: f64 = 0.0001;
/// `.rodata 0x4590b8` (`0x3ff028f5c28f5c29`): fraction sanity ceiling (`1.01`).
pub const REWARD_FRACTION_CEILING: f64 = 1.01;
/// `.rodata 0x459208` (`0x3fefae147ae147ae`): asymmetric upward convergence factor (`0.99`).
pub const STAKING_DECAY_FACTOR: f64 = 0.99;

/// Exact node #115 finite-checked `f64 -> u64` saturating conversion observed at
/// `0x3d66916..0x3d66992`, `0x422b11d..0x422b187`, `0x422b77a..0x422b7ef`, and `0x422a74c..0x422a800`.
///
/// Non-finite (`NaN`, `±inf`) and negative values map to `0`; values `>= u64::MAX as f64`
/// clamp to `u64::MAX`.
#[must_use]
pub fn clamp_f64_to_u64(v: f64) -> u64 {
    if !v.is_finite() || v <= 0.0 {
        return 0;
    }
    if v >= u64::MAX as f64 {
        return u64::MAX;
    }
    v as u64
}

/// Checked sum of the epoch validator stakes (`0x434f110..0x434f28c`).
///
/// The native fold walks every row of the epoch snapshot's map, in either the
/// VecDeque form (40-byte rows, stake at row `+0x20`) or the B-tree form (value
/// `+0x8`, through the iterator `0x37c2ef0`), and adds with `add`/`jb`. An overflow
/// returns `None` (`0x434f288`); an empty map returns `Some(0)` (`0x434f276`).
#[must_use]
pub fn checked_epoch_stake_total<I: IntoIterator<Item = u64>>(stakes: I) -> Option<u64> {
    stakes.into_iter().try_fold(0_u64, u64::checked_add)
}

/// Exact node #115 inverse-square-root quadratic staking emission rate per reward step
/// (`0x3c38360..0x3c3854e`).
///
/// `total_staked_wei` is the checked stake sum of `0x434f110`
/// ([`checked_epoch_stake_total`]); `None` means that sum overflowed `u64`.
///
/// - Returns `None` when the epoch snapshot has no validator stakes entry.
/// - Returns `Some(0.0)` when `rewards_enabled == false` (tested before the sum), or when
///   `reference_supply_wei == 0` or the stake sum overflowed (`and cl, al` at `0x3c3846b`).
/// - A zero or empty stake total is not a zero-rate case: `ratio = 0` takes the `0.015`
///   floor, so `x = 1` and the result is `0.5 / steps_per_year`.
/// - Otherwise:
///   - `step_secs = (reward_period_ms as f64) / 1000.0`
///   - `steps_per_year = if step_secs == inf { 0.0 } else { let s = 31_557_600.0 / step_secs; if s == inf { 0.0 } else { s } }`
///   - `ratio = (total_staked_wei as f64) / (reference_supply_wei as f64)`
///   - `x = 0.015 / ratio.sqrt().max(0.015)`
///   - `annual_rate = x + (-0.5) * x * x`
///   - `step_rate = annual_rate / steps_per_year`
#[must_use]
pub fn reward_rate_per_step(
    has_epoch_stakes: bool,
    rewards_enabled: bool,
    total_staked_wei: Option<u64>,
    reference_supply_wei: u64,
    reward_period_ms: u64,
) -> Option<f64> {
    if !has_epoch_stakes {
        return None;
    }
    let total_staked_wei = match total_staked_wei {
        Some(total) if rewards_enabled && reference_supply_wei != 0 => total,
        _ => return Some(0.0),
    };
    let step_secs = (reward_period_ms as f64) / MS_PER_SECOND;
    let raw_steps_per_year = if step_secs == f64::INFINITY {
        f64::INFINITY
    } else {
        SECONDS_PER_YEAR / step_secs
    };
    let steps_per_year = if raw_steps_per_year == f64::INFINITY {
        0.0
    } else {
        raw_steps_per_year
    };
    let ratio = (total_staked_wei as f64) / (reference_supply_wei as f64);
    let denom = ratio.sqrt().max(EMISSION_BASE_FACTOR);
    let x = EMISSION_BASE_FACTOR / denom;
    let annual_rate = x + EMISSION_QUADRATIC_COEFF * x * x;
    Some(annual_rate / steps_per_year)
}

/// Bucketed periodic timer state matching `CStaking` offsets `+0x2a8..+0x2d8` (`0x3c3f780`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct StakingPeriodicBuckets {
    /// `[self + 0x2b8]`: stage-reward period in ms.
    pub stage_period_ms: u64,
    /// `[self + 0x2c0]`: last triggered stage-reward bucket (`time_ms / stage_period_ms`).
    pub last_stage_bucket: u64,
    /// `[self + 0x2c8]`: distribute-staged-rewards period in ms.
    pub distribute_period_ms: u64,
    /// `[self + 0x2d0]`: last triggered distribution bucket (`time_ms / distribute_period_ms`).
    pub last_distribute_bucket: u64,
    /// `[self + 0x2a8]`: staking-decay period in ms.
    pub decay_period_ms: u64,
    /// `[self + 0x2b0]`: last triggered decay bucket (`time_ms / decay_period_ms`).
    pub last_decay_bucket: u64,
}

/// Which of the 3 periodic tasks triggered on a `CStaking` tick (`0x3c3f780`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PeriodicTriggerMask {
    pub stage_reward: bool,
    pub distribute_staged_rewards: bool,
    pub decay_staking: bool,
}

impl StakingPeriodicBuckets {
    /// Block fields at +0x60/+0x64/+0x68 in 0x3c3f7a1. Assumes a valid
    /// packed date and nonzero periods. Extended nanoseconds on a leap
    /// second contribute to elapsed time before the signed clamp.
    pub fn evaluate_block_time(
        &mut self,
        packed_date: i32,
        seconds: u32,
        nanos: u32,
    ) -> PeriodicTriggerMask {
        let prior_year = i64::from(packed_date >> 13) - 1;
        let ordinal = i64::from((packed_date >> 4) & 0x1ff);
        let day = prior_year * 365 + prior_year.div_euclid(4) - prior_year.div_euclid(100)
            + prior_year.div_euclid(400)
            + ordinal;
        let days = day - i64::from(crate::JailingTime::EPOCH.major);
        let millis = (days * 86_400 + i64::from(seconds)) * 1_000 + i64::from(nanos / 1_000_000);
        self.evaluate_tick(millis.max(0) as u64)
    }

    /// Evaluates the 3 ordered bucket guards (`0x3c3f87d`, `0x3c3fa3e`, `0x3c402a2`) and
    /// advances each triggered bucket strictly when `time_ms / period_ms > last_bucket`.
    pub fn evaluate_tick(&mut self, time_ms: u64) -> PeriodicTriggerMask {
        let stage_reward = advance_bucket(time_ms, self.stage_period_ms, &mut self.last_stage_bucket);
        let distribute_staged_rewards = advance_bucket(
            time_ms,
            self.distribute_period_ms,
            &mut self.last_distribute_bucket,
        );
        let decay_staking = advance_bucket(time_ms, self.decay_period_ms, &mut self.last_decay_bucket);
        PeriodicTriggerMask {
            stage_reward,
            distribute_staged_rewards,
            decay_staking,
        }
    }
}

fn advance_bucket(time_ms: u64, period_ms: u64, last_bucket: &mut u64) -> bool {
    if period_ms == 0 {
        return false;
    }
    let bucket = time_ms / period_ms;
    if bucket > *last_bucket {
        *last_bucket = bucket;
        true
    } else {
        false
    }
}

/// State read by the reward step `0x3d66500`, as `0x422c320` passes it.
#[derive(Debug, Clone, Copy)]
pub struct RewardEligibility<'a> {
    /// Signer of each validator profile (`[self + 0xd0]`, record `+0x3c`).
    pub signers: &'a BTreeMap<[u8; 20], [u8; 20]>,
    /// Active signers, built by `0x4224b30`.
    pub active: &'a BTreeSet<[u8; 20]>,
    /// Jailed signers (`[self + 0x180]`).
    pub jailed: &'a BTreeSet<[u8; 20]>,
}

impl RewardEligibility<'_> {
    fn allows(&self, validator: &[u8; 20]) -> bool {
        self.signers
            .get(validator)
            .is_some_and(|signer| self.active.contains(signer) && !self.jailed.contains(signer))
    }
}

/// Per-validator reward staging (`0x3d66500..0x3d66a5d`).
///
/// A validator without a profile, or whose signer is inactive or jailed, gets
/// `None` and changes nothing. Any other validator gets its requested reward,
/// `stake * step_rate`, or zero when the rate is outside `0.0..=1.01`.
///
/// With a reserve, the reward moves from it into `staged_rewards`, capped by
/// what is left. Without one, the reward is reported but nothing is staged.
pub fn stage_validator_rewards(
    validator_stakes: &BTreeMap<[u8; 20], u64>,
    step_rate: f64,
    eligibility: RewardEligibility<'_>,
    reserve_wei: &mut Option<u64>,
    staged_rewards: &mut BTreeMap<[u8; 20], u64>,
) -> Vec<([u8; 20], Option<u64>)> {
    let rate_allowed = (0.0..=REWARD_FRACTION_CEILING).contains(&step_rate);
    let mut staged_log = Vec::with_capacity(validator_stakes.len());
    for (&validator, &stake_wei) in validator_stakes {
        if !eligibility.allows(&validator) {
            staged_log.push((validator, None));
            continue;
        }
        let requested = if rate_allowed {
            clamp_f64_to_u64((stake_wei as f64) * step_rate)
        } else {
            0
        };
        if requested > 0
            && let Some(reserve) = reserve_wei
        {
            let remaining = reserve.saturating_sub(requested);
            let actual = *reserve - remaining;
            *reserve = remaining;
            let entry = staged_rewards.entry(validator).or_insert(0);
            *entry = entry.saturating_add(actual);
        }
        staged_log.push((validator, Some(requested)));
    }
    staged_log
}

/// Result of distributing one validator's staged reward pool (`0x422abf0..0x422c320`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatorDistributionOutcome {
    pub validator_commission_wei: u64,
    pub delegator_pool_wei: u64,
    pub delegator_payouts: BTreeMap<[u8; 20], u64>,
}

/// Exact node #115 validator commission and pro-rata delegator reward split (`0x422abf0`).
///
/// - Commission fraction: `commission_frac = (commission_bps as f64) * 0.0001`.
///   Guarded at `0x422b0e0` by `commission_frac <= 1.01` (else `0`).
///   `commission_wei = clamp_f64_to_u64(commission_frac * (staged_reward_wei as f64))`.
/// - `delegator_pool = staged_reward_wei.saturating_sub(commission_wei)`.
///   `validator_commission_wei = staged_reward_wei - delegator_pool` (guaranteed `<= staged_reward_wei`).
/// - For each delegator `(user, stake_wei)` with `total_stake_wei > 0`:
///   `share = (stake_wei as f64) / (total_stake_wei as f64)`.
///   Guarded at `0x422b754..0x422b76b` by `0.0 <= share <= 1.01` (else `0`).
///   `payout = clamp_f64_to_u64(share * (delegator_pool as f64))`.
///
/// This is the split alone. The body also selects each stake by epoch, caps each balance
/// credit at the pool still left, adds the long-term lockup bonus and returns the remainder to
/// the reserve; see [`StagedRewardState::distribute_staged_rewards`], which is checked against
/// target-byte vectors (RE-008-i3928-reward-distribution-emulation).
#[must_use]
pub fn distribute_validator_staged_reward(
    staged_reward_wei: u64,
    commission_bps: u64,
    delegator_stakes: &BTreeMap<[u8; 20], u64>,
) -> ValidatorDistributionOutcome {
    let commission_frac = (commission_bps as f64) * COMMISSION_BPS_SCALE;
    let raw_commission = if commission_frac <= REWARD_FRACTION_CEILING {
        clamp_f64_to_u64(commission_frac * (staged_reward_wei as f64))
    } else {
        0
    };
    let delegator_pool_wei = staged_reward_wei.saturating_sub(raw_commission);
    let validator_commission_wei = staged_reward_wei - delegator_pool_wei;

    let total_stake = delegator_stakes
        .values()
        .copied()
        .try_fold(0u64, u64::checked_add);
    let mut delegator_payouts = BTreeMap::new();
    if let Some(total_stake) = total_stake {
        if total_stake > 0 && delegator_pool_wei > 0 {
            let total_f = total_stake as f64;
            let pool_f = delegator_pool_wei as f64;
            for (&user, &stake) in delegator_stakes {
                let share = (stake as f64) / total_f;
                let payout = if (0.0..=REWARD_FRACTION_CEILING).contains(&share) {
                    clamp_f64_to_u64(share * pool_f)
                } else {
                    0
                };
                if payout > 0 {
                    delegator_payouts.insert(user, payout);
                }
            }
        }
    }

    ValidatorDistributionOutcome {
        validator_commission_wei,
        delegator_pool_wei,
        delegator_payouts,
    }
}

/// A decoded 56-byte reward row from 0x422b256 or 0x422b648.
/// The byte at +48 distinguishes aggregate keys, not delegation modes.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RewardDelegation {
    pub amount: u64,
    pub user: crate::Address,
    pub validator: crate::Address,
    pub flag: bool,
}

impl crate::DelegationState {
    /// 0x422bd14 -> 0x3c37ae0. Supply ordered rows up to the end marker
    /// and balances as they stand after distribution. Each amount enters
    /// the returned totals even when the no-lockup attempt is refused.
    pub fn delegate_rewards(
        &mut self,
        chain: crate::StakingChain,
        now: crate::JailingTime,
        rows: impl IntoIterator<Item = RewardDelegation>,
        history: Option<(&StakeHistory<StakeRow>, u64)>,
    ) -> BTreeMap<(crate::Address, bool), u64> {
        let mut totals = BTreeMap::new();
        for row in rows {
            let total = totals.entry((row.user, row.flag)).or_insert(0_u64);
            *total = total.saturating_add(row.amount);
            // Both 0x3c381ff and the returning error path at 0x3c38279
            // advance to the next row. Never retry with the accumulated sum.
            let _ = self.delegate_or_undelegate_at(
                chain,
                now,
                row.user,
                row.validator,
                row.amount,
                crate::DelegationMode::Delegate { no_lockup: true },
                history,
            );
        }
        totals
    }
}

/// Value of the `+0x228` balance map as `0x422abf0` reads and writes it: the amount at
/// value `+0x0` and the long-term lockup end at `+0x8` (packed date `0` = `None`).
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct StakingBalance {
    pub amount: u64,
    pub long_term_lockup_until: Option<crate::JailingTime>,
}

/// A wei over- or underflow that `0x422abf0` reports through slot `0x64e4ea8`
/// (`0x4524e40`, kind byte `0`) and then saturates.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum QtyNote {
    /// `l1/src/qtys/mod.rs:835` (`0x6487460`): checked add, result `u64::MAX`.
    AddOverflow,
    /// `l1/src/qtys/impl_wei.rs:6` (`0x6487478`): checked sub, result `0`.
    SubUnderflow,
}

/// The state `0x422abf0` touches.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct StagedRewardState {
    /// `+0x208`: staged validator rewards, taken (reset to an empty ring) on every enabled
    /// call that resolves a history round.
    pub staged_rewards: BTreeMap<crate::Address, u64>,
    /// `+0x88`/`+0x90`: the reward reserve.
    pub reserve: Option<u64>,
    /// `+0xd0` profile `+0x30`: commission in basis points, per validator.
    pub commission_bps: BTreeMap<crate::Address, u64>,
    /// `+0x110`: validator -> delegator -> stake record.
    pub delegators: BTreeMap<crate::Address, BTreeMap<crate::Address, crate::EpochMinStake>>,
    /// `+0x228`: user balances and long-term lockups.
    pub balances: BTreeMap<crate::Address, StakingBalance>,
}

/// Result of `0x422abf0`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum StagedDistribution {
    /// Context byte `+0x20` clear: result word `0x8000000000000002`, nothing read.
    Disabled,
    /// No history round, or no reserve: result word `0x8000000000000001`.
    Skipped,
    /// The rows handed to `0x3c37ae0` (`0x422bd14`), whose map becomes the result.
    Delegated { rows: Vec<RewardDelegation> },
}

/// Outcome of one `0x422abf0` call: the result and the side effects outside the state.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct StagedDistributionOutcome {
    pub result: StagedDistribution,
    /// Saturations reported through `0x4524e40`, in call order.
    pub notes: Vec<QtyNote>,
    /// `0x422bca9`: the reserve could not absorb the undistributed remainder; error
    /// `0xc3` goes to `0x42320d0` and the reserve keeps its value.
    pub reserve_overflow: bool,
}

fn noted_add(notes: &mut Vec<QtyNote>, left: u64, right: u64) -> u64 {
    left.checked_add(right).unwrap_or_else(|| {
        notes.push(QtyNote::AddOverflow);
        u64::MAX
    })
}

fn noted_sub(notes: &mut Vec<QtyNote>, left: u64, right: u64) -> u64 {
    left.checked_sub(right).unwrap_or_else(|| {
        notes.push(QtyNote::SubUnderflow);
        0
    })
}

impl StagedRewardState {
    /// Node #115 staged-reward distribution body `0x422abf0..0x422c320`.
    ///
    /// `epoch` is the key of the history row `0x3be6f50` resolves from `+0x48` with the clock
    /// at `+0x80` ([`StakeHistory::resolve`]). Per staged validator, in key order:
    /// - no profile: the whole amount returns to the reserve (`0x422b0f0`);
    /// - commission `c = bps * 1e-4`, zero unless `c <= 1.01` (`0x422b0e0`), raw
    ///   `clamp(c * amount)`; the validator's balance gains `amount - sat(amount - raw)` and,
    ///   when the raw commission is non-zero, a `(raw, validator, validator, false)` row is
    ///   pushed (`0x422b256`), so a 1.01 commission row can exceed the staged amount;
    /// - the pool `sat(amount - raw)` returns to the reserve when the validator has no
    ///   delegator map or the checked sum (`0x434f290`) of the selected stakes overflows or is
    ///   zero; a stake is `epoch_min` when `last_epoch == epoch`, else `current`;
    /// - each delegator's payout is `clamp(share * pool)` with `share = stake / sum` in
    ///   `0.0..=1.01`; the balance gains at most what is left of the pool. If the user's
    ///   lockup is still running (`now < until`, `0x422b9b7`), half the payout more comes out
    ///   of the reserve (saturating) and into the balance, and the row carries
    ///   `payout + payout / 2` whatever the reserve held; an expired lockup is cleared. A
    ///   non-zero row amount pushes `(amount, user, validator, true)` (`0x422b648`);
    /// - what is left of the pool returns to the reserve (`0x422bbb0`).
    ///
    /// The remainder is added to the reserve after the loop (`0x422bca0`).
    pub fn distribute_staged_rewards(
        &mut self,
        enabled: bool,
        epoch: Option<u64>,
        now: crate::JailingTime,
    ) -> StagedDistributionOutcome {
        let mut notes = Vec::new();
        let mut reserve_overflow = false;
        let result = if !enabled {
            StagedDistribution::Disabled
        } else if let Some(epoch) = epoch {
            if self.reserve.is_none() {
                StagedDistribution::Skipped
            } else {
                let rows = self.distribute(epoch, now, &mut notes, &mut reserve_overflow);
                StagedDistribution::Delegated { rows }
            }
        } else {
            // 0x422ad46: the staged map is drained and dropped without paying anything.
            self.staged_rewards.clear();
            StagedDistribution::Skipped
        };
        StagedDistributionOutcome {
            result,
            notes,
            reserve_overflow,
        }
    }

    fn distribute(
        &mut self,
        epoch: u64,
        now: crate::JailingTime,
        notes: &mut Vec<QtyNote>,
        reserve_overflow: &mut bool,
    ) -> Vec<RewardDelegation> {
        let mut rows = Vec::new();
        let mut returned = 0_u64;
        for (validator, amount) in std::mem::take(&mut self.staged_rewards) {
            let Some(&bps) = self.commission_bps.get(&validator) else {
                returned = noted_add(notes, returned, amount);
                continue;
            };
            let fraction = (bps as f64) * COMMISSION_BPS_SCALE;
            let raw = if fraction <= REWARD_FRACTION_CEILING {
                clamp_f64_to_u64(fraction * (amount as f64))
            } else {
                0
            };
            let pool = noted_sub(notes, amount, raw);
            let entry = self.balances.entry(validator).or_default();
            entry.amount = noted_add(notes, entry.amount, amount - pool);
            if raw != 0 {
                rows.push(RewardDelegation {
                    amount: raw,
                    user: validator,
                    validator,
                    flag: false,
                });
            }
            let selected = |stake: &crate::EpochMinStake| {
                if stake.last_epoch == epoch {
                    stake.epoch_min
                } else {
                    stake.current
                }
            };
            let sum = self.delegators.get(&validator).and_then(|map| {
                map.values()
                    .try_fold(0_u64, |acc, stake| acc.checked_add(selected(stake)))
            });
            let Some(sum) = sum.filter(|&sum| sum != 0) else {
                returned = noted_add(notes, returned, pool);
                continue;
            };
            let (sum_f, pool_f) = (sum as f64, pool as f64);
            let mut left = pool;
            for (&user, stake) in &self.delegators[&validator] {
                let share = (selected(stake) as f64) / sum_f;
                let payout = if (0.0..=REWARD_FRACTION_CEILING).contains(&share) {
                    clamp_f64_to_u64(share * pool_f)
                } else {
                    0
                };
                let entry = self.balances.entry(user).or_default();
                let next = noted_sub(notes, left, payout);
                entry.amount = noted_add(notes, entry.amount, left - next);
                left = next;
                let mut row_amount = payout;
                match entry.long_term_lockup_until {
                    Some(until) if now < until => {
                        let bonus = payout >> 1;
                        let reserve = self.reserve.get_or_insert(0);
                        let after = noted_sub(notes, *reserve, bonus);
                        let taken = *reserve - after;
                        *reserve = after;
                        entry.amount = noted_add(notes, entry.amount, taken);
                        row_amount = noted_add(notes, bonus, payout);
                    }
                    Some(_) => entry.long_term_lockup_until = None,
                    None => {}
                }
                if row_amount != 0 {
                    rows.push(RewardDelegation {
                        amount: row_amount,
                        user,
                        validator,
                        flag: true,
                    });
                }
            }
            returned = noted_add(notes, returned, left);
        }
        match &mut self.reserve {
            Some(reserve) => match reserve.checked_add(returned) {
                Some(total) => *reserve = total,
                None => *reserve_overflow = true,
            },
            None => self.reserve = Some(returned),
        }
        rows
    }
}

/// Asymmetric `0.99` staking-tier decay entry (`0x422a7a0..0x422a804`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DecayedStakeEntry {
    /// `(%rdx)`: decayed / effective stake updated in place.
    pub decayed_wei: u64,
    /// `0x8(%rdx)`: raw current stake.
    pub raw_wei: u64,
}

/// Applies one node #115 `decay_staking` step (`0x422a630..0x422abe5`) to a single entry:
/// - If `raw_wei < decayed_wei`: instant drop `decayed_wei = raw_wei` (`0x422a7ad jb`).
/// - If `raw_wei >= decayed_wei`: closes 99% of the upward gap (`delta = clamp_f64_to_u64(((raw - decayed) as f64) * 0.99)`),
///   keeping `decayed_wei` unchanged on `u64` addition overflow (`0x422a78e jb -> 0x422a801`).
pub fn apply_decay_staking_step(entry: &mut DecayedStakeEntry) {
    if entry.raw_wei < entry.decayed_wei {
        entry.decayed_wei = entry.raw_wei;
        return;
    }
    let diff = entry.raw_wei - entry.decayed_wei;
    let delta = clamp_f64_to_u64((diff as f64) * STAKING_DECAY_FACTOR);
    if let Some(updated) = entry.decayed_wei.checked_add(delta) {
        entry.decayed_wei = updated;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reward_rate_matches_inverse_sqrt_quadratic_curve_and_floor() {
        // Missing epoch stakes -> None
        assert_eq!(reward_rate_per_step(false, true, Some(100), 1000, 60_000), None);
        // Disabled, zero supply or an overflowed stake sum -> Some(0.0)
        assert_eq!(reward_rate_per_step(true, false, Some(100), 1000, 60_000), Some(0.0));
        assert_eq!(reward_rate_per_step(true, true, Some(100), 0, 60_000), Some(0.0));
        assert_eq!(reward_rate_per_step(true, true, None, 1000, 60_000), Some(0.0));
        // A zero stake total takes the 0.015 floor (x = 1, annual 0.5), as 0x3c38360 does.
        assert_eq!(
            reward_rate_per_step(true, true, Some(0), 1000, 60_000),
            Some(0.5 / (31_557_600.0 / 60.0))
        );
        assert_eq!(checked_epoch_stake_total([]), Some(0));
        assert_eq!(checked_epoch_stake_total([u64::MAX, 1]), None);

        // 36% staked (sqrt = 0.6 > 0.015), 1-minute step (60_000 ms = 60s):
        // x = 0.015 / 0.6 = 0.025; annual = 0.025 - 0.5 * 0.000625 = 0.0246875
        // steps_per_year = 31_557_600 / 60 = 525_960
        let r = reward_rate_per_step(true, true, Some(360_000), 1_000_000, 60_000).unwrap();
        let expected = (0.025 - 0.5 * 0.025 * 0.025) / (31_557_600.0 / 60.0);
        assert!((r - expected).abs() < 1e-18);

        // Floor clamp: ratio = 1e-6 -> sqrt = 0.001 < 0.015 -> denom = 0.015 -> x = 1.0 -> annual = 0.5
        let r_floor = reward_rate_per_step(true, true, Some(1), 1_000_000, 31_557_600_000).unwrap();
        assert!((r_floor - 0.5).abs() < 1e-15);
    }

    #[test]
    fn periodic_buckets_staging_commission_split_and_decay_work_end_to_end() {
        let mut buckets = StakingPeriodicBuckets {
            stage_period_ms: 60_000,
            last_stage_bucket: 0,
            distribute_period_ms: 86_400_000,
            last_distribute_bucket: 0,
            decay_period_ms: 3_600_000,
            last_decay_bucket: 0,
        };
        let m1 = buckets.evaluate_tick(60_000);
        assert_eq!(
            m1,
            PeriodicTriggerMask {
                stage_reward: true,
                distribute_staged_rewards: false,
                decay_staking: false,
            }
        );
        // Same bucket does not re-trigger
        assert!(!buckets.evaluate_tick(119_999).stage_reward);
        // 1 day later triggers all 3
        let m2 = buckets.evaluate_tick(86_400_000);
        assert!(m2.stage_reward && m2.distribute_staged_rewards && m2.decay_staking);

        // Reserve-capped staging
        let v1 = [1u8; 20];
        let v2 = [2u8; 20];
        let mut stakes = BTreeMap::new();
        stakes.insert(v1, 10_000);
        stakes.insert(v2, 10_000);
        let signers = BTreeMap::from([(v1, [0xa1; 20]), (v2, [0xa2; 20])]);
        let active = BTreeSet::from([[0xa1; 20], [0xa2; 20]]);
        let jailed = BTreeSet::new();
        let eligibility = RewardEligibility {
            signers: &signers,
            active: &active,
            jailed: &jailed,
        };
        let mut reserve = Some(150u64);
        let mut staged = BTreeMap::new();
        let log = stage_validator_rewards(&stakes, 0.01, eligibility, &mut reserve, &mut staged);
        assert_eq!(log, vec![(v1, Some(100)), (v2, Some(100))]);
        assert_eq!(reserve, Some(0));
        assert_eq!(staged[&v1], 100);
        assert_eq!(staged[&v2], 50); // capped by remaining reserve

        // Commission split (5% = 500 bps) + pro-rata delegators
        let mut dels = BTreeMap::new();
        dels.insert([0x10; 20], 3_000);
        dels.insert([0x20; 20], 7_000);
        let dist = distribute_validator_staged_reward(10_000, 500, &dels);
        assert_eq!(dist.validator_commission_wei, 500);
        assert_eq!(dist.delegator_pool_wei, 9_500);
        assert_eq!(dist.delegator_payouts[&[0x10; 20]], 2_850);
        assert_eq!(dist.delegator_payouts[&[0x20; 20]], 6_650);

        // Commission > 101% (e.g. 10_200 bps -> 1.02 > 1.01) zeroes commission per 0x422b0e0
        let dist_bad = distribute_validator_staged_reward(10_000, 10_200, &dels);
        assert_eq!(dist_bad.validator_commission_wei, 0);
        assert_eq!(dist_bad.delegator_pool_wei, 10_000);

        // Asymmetric 0.99 decay: upward ramps by 99% of gap, downward drops instantly
        let mut entry = DecayedStakeEntry {
            decayed_wei: 0,
            raw_wei: 10_000,
        };
        apply_decay_staking_step(&mut entry);
        assert_eq!(entry.decayed_wei, 9_900);
        apply_decay_staking_step(&mut entry);
        assert_eq!(entry.decayed_wei, 9_999);
        entry.raw_wei = 1_000;
        apply_decay_staking_step(&mut entry);
        assert_eq!(entry.decayed_wei, 1_000);
    }

    #[test]
    fn rewards_skip_unknown_inactive_and_jailed_validators() {
        let stakes: BTreeMap<_, _> = (1..=4u8).map(|n| ([n; 20], 10_000)).collect();
        // Validator 1 has no profile, 2 is inactive, 3 is jailed, 4 is eligible.
        let signers = BTreeMap::from([
            ([2; 20], [0xa2; 20]),
            ([3; 20], [0xa3; 20]),
            ([4; 20], [0xa4; 20]),
        ]);
        let active = BTreeSet::from([[0xa3; 20], [0xa4; 20]]);
        let jailed = BTreeSet::from([[0xa3; 20]]);
        let eligibility = RewardEligibility {
            signers: &signers,
            active: &active,
            jailed: &jailed,
        };
        let mut reserve = Some(1_000);
        let mut staged = BTreeMap::new();
        let log = stage_validator_rewards(&stakes, 0.01, eligibility, &mut reserve, &mut staged);
        assert_eq!(
            log,
            vec![
                ([1; 20], None),
                ([2; 20], None),
                ([3; 20], None),
                ([4; 20], Some(100))
            ]
        );
        assert_eq!(reserve, Some(900));
        assert_eq!(staged, BTreeMap::from([([4; 20], 100)]));

        // Jailing is by signer, not by validator address.
        let jailed = BTreeSet::from([[4; 20]]);
        let eligibility = RewardEligibility {
            jailed: &jailed,
            ..eligibility
        };
        let log = stage_validator_rewards(&stakes, 0.01, eligibility, &mut reserve, &mut staged);
        assert_eq!(log[2..], [([3; 20], Some(100)), ([4; 20], Some(100))]);
    }

    #[test]
    fn rewards_need_a_rate_in_range_and_a_reserve_to_stage() {
        let stakes = BTreeMap::from([([1; 20], 100)]);
        let signers = BTreeMap::from([([1; 20], [0xa1; 20])]);
        let active = BTreeSet::from([[0xa1; 20]]);
        let jailed = BTreeSet::new();
        let eligibility = RewardEligibility {
            signers: &signers,
            active: &active,
            jailed: &jailed,
        };
        let run = |rate, reserve: &mut Option<u64>| {
            let mut staged = BTreeMap::new();
            let log = stage_validator_rewards(&stakes, rate, eligibility, reserve, &mut staged);
            (log[0].1, staged.len())
        };
        let mut reserve = Some(1_000);
        for rate in [-0.1, 1.02, f64::NAN, f64::INFINITY] {
            assert_eq!(run(rate, &mut reserve), (Some(0), 0), "{rate}");
        }
        assert_eq!(reserve, Some(1_000));
        assert_eq!(run(1.01, &mut reserve), (Some(101), 1));
        assert_eq!(reserve, Some(899));

        // No reserve: reported, not staged.
        assert_eq!(run(0.5, &mut None), (Some(50), 0));
    }
}
