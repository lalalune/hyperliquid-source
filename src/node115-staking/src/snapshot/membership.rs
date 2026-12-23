//! Staking signer gate (0x3c3b2b0) and CSigner wrapper (0x2b70940).
use super::history::{HistoryRows, StakeHistory};
use crate::{
    ActiveValidatorStake, Address, DelegationState, JailingAction, JailingError, JailingTime,
    ValidatorLifecycleState,
};
use std::collections::{BTreeMap, BTreeSet};

/// Fields consumed by 0x4224b30 in a resolved history value.
#[derive(Default)]
pub struct StakeRow {
    pub limit: Option<usize>,
    pub active: BTreeMap<Address, ActiveValidatorStake>,
}

impl StakeRow {
    fn current_total(&self) -> Option<u64> {
        crate::rewards::checked_epoch_stake_total(
            self.active.values().map(|stake| stake.current_stake),
        )
    }
}

/// Live profiles and the chain's protected owners reside on ValidatorLifecycleState.
/// The history clock (+0x80) is separate from the action timestamp.
pub struct StakingView<'a> {
    pub history: &'a StakeHistory<StakeRow>,
    pub clock: u64,
    pub delegations: &'a DelegationState,
    pub live_limit: Option<usize>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignerError {
    NotMember,
    Action(JailingError),
}

impl SignerError {
    pub const fn status_code(self) -> u16 {
        match self {
            Self::NotMember => 0x99,
            Self::Action(err) => err.status_code(),
        }
    }
}

/// Inputs from one historical row for reward staging (0x422c320).
pub struct RewardSnapshot {
    pub round: u64,
    /// Stake sum for the rate calculation before eligibility filtering. None means overflow.
    pub current_total: Option<u64>,
    /// The staging iterator visits all owners, even those outside the cap.
    pub minimum_stakes: BTreeMap<Address, u64>,
    pub active_signers: BTreeSet<Address>,
}

impl StakingView<'_> {
    fn weights(
        &self,
        state: &ValidatorLifecycleState,
        historical: Option<&StakeRow>,
    ) -> BTreeMap<Address, u64> {
        let (active, limit) = match historical {
            Some(row) => (&row.active, row.limit),
            None => (&self.delegations.active_stakes, self.live_limit),
        };
        state.signer_weights(&state.select_epoch_owners(active, limit, self.delegations))
    }

    /// Rate on a triggered stage, before capture. At 0x22ed92d only tag 1
    /// looks up the owner +0x88 key. This map uses exact keys, independently
    /// of the predecessor rule for the epoch. Assume sorted, unique ring keys.
    /// Supply the nonzero period that was used to trigger this stage.
    #[must_use]
    pub fn stage_reward_rate(
        &self,
        tag: u32,
        key: u64,
        references: &HistoryRows<u64>,
        stage_period_ms: u64,
    ) -> Option<f64> {
        let reference = match references {
            _ if tag != 1 => None,
            HistoryRows::Ring(rows) => rows
                .binary_search_by_key(&key, |pair| pair.0)
                .ok()
                .map(|index| rows[index].1),
            HistoryRows::Tree(rows) => rows.get(&key).copied(),
        };
        // 0x422c363 forwards the pair. 0x3c3837d resolves history before
        // 0x3c38390 checks presence. Only a hit reaches the current-stake fold.
        let (_, row) = self.history.resolve(self.clock)?;
        let Some(reference) = reference else {
            return Some(0.0);
        };
        crate::rewards::reward_rate_per_step(
            true,
            true,
            row.current_total(),
            reference,
            stage_period_ms,
        )
    }

    /// Read on a stage bucket advance, before the same tick's capture.
    /// Both 0x3c3837d and 0x422c396 use the stored round. Neither falls
    /// back to live stakes. The immutable view lets us share the lookup.
    pub fn reward_snapshot(&self, state: &ValidatorLifecycleState) -> Option<RewardSnapshot> {
        let (&round, row) = self.history.resolve(self.clock)?;
        Some(RewardSnapshot {
            round,
            current_total: row.current_total(),
            minimum_stakes: row
                .active
                .iter()
                .map(|(&owner, stake)| (owner, stake.epoch_min_stake))
                .collect(),
            active_signers: self.weights(state, Some(row)).into_keys().collect(),
        })
    }

    /// An absent history row falls back to the live prefix at 0x3c3b2ea.
    /// A present empty map or a zero cap still uses that historical row.
    pub fn contains_signer(&self, state: &ValidatorLifecycleState, signer: &Address) -> bool {
        if state.permissionless {
            let row = self.history.resolve(self.clock).map(|(_, value)| value);
            self.weights(state, row).contains_key(signer)
        } else {
            state.allowlist.iter().any(|owner| {
                state
                    .validators
                    .get(owner)
                    .is_some_and(|v| v.profile.signer == *signer)
            })
        }
    }

    /// Reject before any action writes. Only the peer arm requires historical
    /// weights after admission. Its miss at 0x3c3c565 succeeds without a vote.
    pub fn apply_signer_action(
        &self,
        state: &mut ValidatorLifecycleState,
        signer: Address,
        now: JailingTime,
        action: JailingAction,
    ) -> Result<(), SignerError> {
        if !self.contains_signer(state, &signer) {
            return Err(SignerError::NotMember);
        }
        let weights = match action {
            JailingAction::VoteToJail { .. } => self
                .history
                .resolve(self.clock)
                .map(|(_, row)| self.weights(state, Some(row))),
            _ => None,
        };
        state
            .apply_jailing_action(signer, now, action, weights.as_ref())
            .map_err(SignerError::Action)
    }
}

/// History configuration at staking +0x70 and +0x78, independent of
/// reward scheduling and of the per-row validator limit.
#[derive(Clone, Copy)]
pub struct HistoryPolicy {
    pub interval: u64,
    pub capacity: usize,
}

impl StakeHistory<StakeRow> {
    /// History and retired signer effects of 0x3c3f780. The incoming
    /// round is separate from the stored clock used for the lagged read.
    pub fn tick_retirements(
        &mut self,
        state: &mut ValidatorLifecycleState,
        policy: HistoryPolicy,
        round: u64,
        clock: u64,
        limit: Option<usize>,
        live: &DelegationState,
    ) {
        if self
            .latest_round()
            .is_none_or(|last| round >= last.saturating_add(policy.interval))
        {
            self.capture(round, limit, live, policy.capacity);
        }
        if let Some((&key, _)) = self.resolve(clock) {
            for signer in state.expired_signers(key) {
                state.retired_signer_rounds.remove(&signer);
                state.retired_signer_owners.remove(&signer);
                state.retired_signers.remove(&signer);
                state.jailed_signers.remove(&signer);
            }
        }
    }
}

impl ValidatorLifecycleState {
    /// 0x3d6c410 gathers keys before either map is mutated. Undated
    /// records cannot establish expiry, including legacy key-only imports.
    #[inline(never)]
    fn expired_signers(&self, key: u64) -> Vec<Address> {
        self.retired_signer_rounds
            .iter()
            .filter_map(|(&signer, &stamp)| (stamp < key).then_some(signer))
            .collect()
    }
}

impl ValidatorLifecycleState {
    /// Successful restore (0x3c374e0). The +0xd0 projection uses profile
    /// signers even for owners outside the selected validator prefix.
    /// The +0x1e8 lookup tests membership only, without an epoch cutoff.
    pub fn restore_jailed_signers(&mut self) {
        let active: BTreeSet<_> = self
            .validators
            .values()
            .map(|validator| validator.profile.signer)
            .collect();
        self.jailed_signers
            .retain(|key| active.contains(key) || self.retired_signers.contains(key));
    }
}

/// Inputs to proposer event construction (0x595cb30 through 0x595d5b0).
#[derive(Debug)]
pub struct ProposerStakes {
    pub weights: BTreeMap<Address, u64>,
    pub total: u64,
    /// Jailed keys and the additional set at validator-set +0x70.
    pub combined: BTreeSet<Address>,
    pub deduction: u64,
}

impl super::history::StakingHistories {
    /// Supply historical signer weights as published to the validator set.
    /// Current owner profiles cannot substitute for that history.
    pub fn proposer_stakes(
        &self,
        jail_anchor: u64,
        published: &StakeHistory<BTreeMap<Address, u64>>,
        committed_round: u64,
        extra: &BTreeSet<Address>,
    ) -> Result<ProposerStakes, u64> {
        let jailed = self.jailed_at(jail_anchor, committed_round)?;
        let (_, row) = published.resolve(committed_round).ok_or(committed_round)?;
        let mut weights = BTreeMap::new();
        let mut total = 0u64;
        for (&signer, &weight) in row {
            if !jailed.contains(&signer) {
                weights.insert(signer, weight);
                total = total.saturating_add(weight);
            }
        }
        // Absent keys also contribute to the divisor at 0x595d5a7.
        let combined: BTreeSet<_> = jailed.union(extra).copied().collect();
        let deduction = total
            .saturating_sub(1_000)
            .checked_div(combined.len() as u64)
            .unwrap_or(0);
        Ok(ProposerStakes {
            weights,
            total,
            combined,
            deduction,
        })
    }
}

/// Complete logical payload after the round word in the 80-byte history row.
/// The member set at +0x30 is independent of the ranked owners at +0x10.
#[derive(Default)]
pub struct ExecutionStakeRow {
    pub stake: StakeRow,
    pub members: BTreeSet<Address>,
}

#[derive(Debug, PartialEq, Eq)]
pub struct ExecutionSigners {
    pub weights: BTreeMap<Address, u64>,
    pub members: BTreeSet<Address>,
}

impl ExecutionStakeRow {
    /// Project one payload (0x4dff980), before any downstream jail filtering.
    /// Supply the live profiles, chain-specific protected set and delegation
    /// context at publication time. The outer walker handles empty stake rows.
    pub fn project(
        &self,
        state: &ValidatorLifecycleState,
        delegations: &DelegationState,
    ) -> ExecutionSigners {
        let selected = state.select_epoch_owners(&self.stake.active, self.stake.limit, delegations);
        let weights = state.signer_weights(&selected);
        // 0x37bf896..0x37bf8a2 resolves exactly once. Deduplicate after
        // remapping, including collisions with an unresolved raw key.
        let members = self
            .members
            .iter()
            .map(|owner| {
                state
                    .validators
                    .get(owner)
                    .map_or(*owner, |v| v.profile.signer)
            })
            .collect();
        ExecutionSigners { weights, members }
    }
}
