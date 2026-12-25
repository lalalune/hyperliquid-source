//! Rewards and decay in the staking work at the end of a block (`0x3c3f780`).
//!
//! #115 does this work in four steps, and each reads what the ones before it left:
//! 1. `0x422c320` stages rewards, if a stage is due;
//! 2. `0x422abf0` pays the staged rewards and delegates them, if a distribution is due;
//! 3. `0x420bba0`, `0x420b9c0` and `0x3d6c410` add the rows of jailed signers and of stakes, and
//!    forget signers that were retired before the epoch (`StakingHistories::tick`);
//! 4. `0x422a630` moves the epoch stakes towards the current ones, if a decay is due.
//!
//! So a new row has the rewards of its block, and not the decay. [`RewardCycle::pay`] is steps 1
//! and 2, and [`DelegationState::decay_stakes`] is step 4. The caller does step 3 between them.
//! Evidence: `research/work-items/RE-008-i3928-staking-end-block-emulation`.

use crate::rewards::{
    DecayedStakeEntry, RewardEligibility, StagedDistribution, StagedRewardState, StakingBalance,
    StakingPeriodicBuckets, apply_decay_staking_step, stage_validator_rewards,
};
use crate::snapshot::history::{HistoryRows, StakeHistory};
use crate::snapshot::membership::{StakeRow, StakingView};
use crate::{Address, DelegationState, JailingTime, StakingChain, ValidatorLifecycleState};
use std::collections::BTreeMap;

/// What the rewards keep from block to block.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct RewardCycle {
    /// `+0x2a8..+0x2d8`. #115 divides by the periods. Here a period of 0 means that its step is off.
    pub buckets: StakingPeriodicBuckets,
    /// `+0x88`, which pays for all rewards.
    pub reserve: Option<u64>,
    /// `+0x208`, by validator.
    pub staged: BTreeMap<Address, u64>,
}

/// A block, and the state that the rewards read and leave as it is.
#[derive(Clone, Copy)]
pub struct RewardBlock<'a> {
    pub chain: StakingChain,
    /// `+0x60` of the block record.
    pub now: JailingTime,
    /// `token_to_max_supply` of the native token, which the stake is compared with.
    pub max_supply: Option<u64>,
    pub history: &'a StakeHistory<StakeRow>,
    /// Clock of the epoch lookup (`+0x80`).
    pub clock: u64,
    pub validators: &'a ValidatorLifecycleState,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Staged {
    /// `0x422c320` returns the word `0x8000000000000002`, which `0x3c3f780` makes `..01`.
    NotDue,
    /// Word `0x8000000000000001`: there is no epoch.
    Skipped,
    /// Each validator of the epoch, and the reward that it was due.
    Rows(Vec<(Address, Option<u64>)>),
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Distributed {
    NotDue,
    /// There is no epoch or no reserve.
    Skipped,
    /// What each user was due, apart for commissions (`false`) and delegations (`true`).
    Totals(BTreeMap<(Address, bool), u64>),
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RewardOutcome {
    pub staged: Staged,
    pub distributed: Distributed,
    /// Whether [`DelegationState::decay_stakes`] is due after the history rows.
    pub decay: bool,
}

/// Milliseconds since 1970, and 0 before (`0x3c3f7a1..0x3c3f879`).
fn millis(time: JailingTime) -> u64 {
    let days = i64::from(time.major) - i64::from(JailingTime::EPOCH.major);
    let millis = (days * 86_400 + i64::from(time.seconds)) * 1_000 + i64::from(time.nanos / 1_000_000);
    millis.max(0) as u64
}

impl RewardCycle {
    pub fn pay(
        &mut self,
        block: RewardBlock<'_>,
        stakes: &mut DelegationState,
        lockups: &mut BTreeMap<Address, JailingTime>,
    ) -> RewardOutcome {
        let due = self.buckets.evaluate_tick(millis(block.now));
        let staged = if due.stage_reward { self.stage(block, stakes) } else { Staged::NotDue };
        let distributed = if due.distribute_staged_rewards {
            self.distribute(block, stakes, lockups)
        } else {
            Distributed::NotDue
        };
        RewardOutcome { staged, distributed, decay: due.decay_staking }
    }

    fn stage(&mut self, block: RewardBlock<'_>, stakes: &DelegationState) -> Staged {
        let view = StakingView {
            history: block.history,
            clock: block.clock,
            delegations: stakes,
            live_limit: None,
        };
        let supply = HistoryRows::Ring(block.max_supply.map(|supply| (0, supply)).into_iter().collect());
        let rate = view.stage_reward_rate(1, 0, &supply, self.buckets.stage_period_ms);
        let Some((rate, epoch)) = rate.zip(view.reward_snapshot(block.validators)) else {
            return Staged::Skipped;
        };
        let profiles = block.validators.validators.iter();
        let signers = profiles.map(|(owner, v)| (*owner, v.profile.signer)).collect();
        let eligibility = RewardEligibility {
            signers: &signers,
            active: &epoch.active_signers,
            jailed: &block.validators.jailed_signers,
        };
        Staged::Rows(stage_validator_rewards(
            &epoch.minimum_stakes,
            rate,
            eligibility,
            &mut self.reserve,
            &mut self.staged,
        ))
    }

    fn distribute(
        &mut self,
        block: RewardBlock<'_>,
        stakes: &mut DelegationState,
        lockups: &mut BTreeMap<Address, JailingTime>,
    ) -> Distributed {
        let mut balances: BTreeMap<_, StakingBalance> = std::mem::take(&mut stakes.user_balances)
            .into_iter()
            .map(|(user, amount)| (user, StakingBalance { amount, long_term_lockup_until: None }))
            .collect();
        for (user, until) in std::mem::take(lockups) {
            balances.entry(user).or_default().long_term_lockup_until = Some(until);
        }
        let profiles = block.validators.validators.iter();
        let mut state = StagedRewardState {
            staged_rewards: std::mem::take(&mut self.staged),
            reserve: self.reserve,
            commission_bps: profiles.map(|(owner, v)| (*owner, v.profile.commission_bps)).collect(),
            delegators: std::mem::take(&mut stakes.validator_delegators),
            balances,
        };
        let epoch = block.history.resolve(block.clock).map(|(&round, _)| round);
        let outcome = state.distribute_staged_rewards(true, epoch, block.now);
        self.staged = state.staged_rewards;
        self.reserve = state.reserve;
        stakes.validator_delegators = state.delegators;
        for (user, balance) in state.balances {
            stakes.user_balances.insert(user, balance.amount);
            if let Some(until) = balance.long_term_lockup_until {
                lockups.insert(user, until);
            }
        }
        match outcome.result {
            StagedDistribution::Disabled => Distributed::NotDue,
            StagedDistribution::Skipped => Distributed::Skipped,
            StagedDistribution::Delegated { rows } => {
                let history = Some((block.history, block.clock));
                Distributed::Totals(stakes.delegate_rewards(block.chain, block.now, rows, history))
            }
        }
    }
}

impl DelegationState {
    /// `0x422a630`. The epoch stake of a validator covers most of the way up to the current
    /// stake, and goes down to it at once.
    pub fn decay_stakes(&mut self) {
        for stake in self.active_stakes.values_mut() {
            let mut entry = DecayedStakeEntry {
                decayed_wei: stake.epoch_min_stake,
                raw_wei: stake.current_stake,
            };
            apply_decay_staking_step(&mut entry);
            stake.epoch_min_stake = entry.decayed_wei;
        }
    }
}
