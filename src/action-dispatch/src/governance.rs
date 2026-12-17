//! Node #115 central arms 49 and 50, after common admission and the mode gate.
//! Timestamps use the staking model's CE day, second and nanosecond ordering.
use crate::{
    accounts::{staking_chain, staking_time, AccountState},
    selection::{ActionView, DispatchError, HandlerContext, HandlerResult},
};
use action_wire::Address;
use node115_staking::{
    apply_long_term_vote_boost, validate_proposal_creation, JailingTime, RecordedVote, VoteError,
};
use std::collections::BTreeMap;

/// Inputs to 0x3c47b60 for the selected native token. The address iterator
/// and spot balances are supplied after their respective spot lookups.
#[derive(Clone, Debug, Default)]
pub struct ProposalSupply {
    pub token: usize,
    /// Values at the selected key of spot +0x510 and +0x530, zero on miss.
    pub issued: u64,
    pub removed: u64,
    /// Each address and its spot component at 0x3c48243 or 0x3c48267.
    pub excluded: Vec<(Address, u64)>,
    /// Staking +0x90 if +0x88 is set, otherwise zero.
    pub staking_deduction: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Proposal {
    pub proposer: Address,
    pub title: String,
    pub description: String,
    pub end_time: JailingTime,
    pub votes: BTreeMap<Address, RecordedVote>,
    /// Proposal record +0x50, stored by 0x3c34f1f.
    pub threshold: u64,
    pub long_window: bool,
}

impl AccountState {
    /// 0x4221a90 returns zero on overflow. All three consumers use this
    /// result, including the per-address stake snapshot at 0x3c3ae00.
    fn vote_amount(&self, user: &Address) -> u64 {
        self.staking
            .user_delegations
            .get(user)
            .and_then(|rows| {
                rows.values()
                    .try_fold(0u64, |sum, d| sum.checked_add(d.amount))
            })
            .unwrap_or(0)
    }

    fn proposal_base(&self, supply: &ProposalSupply) -> Result<u64, DispatchError> {
        let overflow = DispatchError::Rejected(0xc3);
        let mut excluded = 0u64;
        let mut seen = std::collections::BTreeSet::new();
        for (user, spot) in &supply.excluded {
            // An excluded account is one account however many times it is
            // listed: counting it again would subtract its vote amount,
            // liquid balance, pending withdrawals and spot component
            // repeatedly and shrink the base (and with it the proposal
            // threshold) below the supply that is actually excluded.
            if !seen.insert(*user) {
                continue;
            }
            let liquid = self.staking.user_balances.get(user).copied().unwrap_or(0);
            let pending = self
                .staking
                .pending_withdrawals
                .get(user)
                .copied()
                .unwrap_or(0);
            // 0x3c482da adds only the first three words returned through
            // slot 0x64e7098. The fourth word is a count, not a balance.
            let amount = [
                self.vote_amount(user),
                liquid.saturating_sub(pending),
                pending,
            ]
            .into_iter()
            .try_fold(*spot, u64::checked_add)
            .ok_or(overflow)?;
            excluded = excluded.checked_add(amount).ok_or(overflow)?;
        }
        // Token 1 adjusts a different result field (+0x20). Its overflow
        // still rejects the entire snapshot before the +0x30 value is read.
        if supply.token == 1 {
            supply
                .issued
                .checked_add(0x2461_39ca_8000)
                .ok_or(overflow)?;
        }
        Ok(supply
            .issued
            .saturating_sub(supply.removed)
            .saturating_sub(excluded)
            .saturating_sub(supply.staking_deduction))
    }

    pub(crate) fn governance_propose<R>(
        &mut self,
        original: Address,
        action: ActionView<'_>,
        context: &HandlerContext,
    ) -> Result<HandlerResult<R>, DispatchError> {
        if !self.staking.native_token_exists {
            return Err(DispatchError::Rejected(0x10a));
        }
        let base = self.proposal_base(
            context
                .proposal_supply
                .as_ref()
                .ok_or(DispatchError::MissingProposalSupply)?,
        )?;
        let title = action.text(8)?;
        let description = std::str::from_utf8(action.bounded_string(0x20, 1000)?)
            .map_err(|_| DispatchError::InvalidText(0x20))?;
        let long_window = match *action.bytes.get(0x61).ok_or(DispatchError::Truncated)? {
            0 => false,
            1 => true,
            other => return Err(DispatchError::InvalidProposalWindow(other)),
        };
        let key = context.event_words.map_or([0; 32], |[a, b]| {
            node115_event_context_id::event_context(context.mode_b9a, a, b, 0)
        });
        let existing = self
            .proposals
            .values()
            .filter(|p| p.proposer == original)
            .count();
        let end = validate_proposal_creation(
            staking_chain(context)?,
            staking_time(context)?,
            title,
            description,
            self.vote_amount(&original),
            self.proposals.contains_key(&key),
            existing,
            long_window,
        )
        .map_err(|e| DispatchError::Rejected(e.native_tag()))?;
        // The fallback cursor at 0x4679d0 is the last representable instant.
        let end_time = end.min(JailingTime::new(95_745_399, 86_399, 999_999_999));
        // 0x3c34df5 converts the unsigned base to binary64 before multiplying.
        let fraction = if long_window { 0.1 } else { 0.05 };
        let threshold = (base as f64 * fraction) as u64;
        self.proposals.insert(
            key,
            Proposal {
                proposer: original,
                title: title.into(),
                description: description.into(),
                end_time,
                votes: BTreeMap::new(),
                threshold,
                long_window,
            },
        );
        Ok(HandlerResult::ProposalCreated(key))
    }

    /// 0x64e5bc0 resolves to 0x3c33f10. Preserve the native check order and
    /// update the same per-validator locks read by TokenDelegate.
    pub(crate) fn governance_vote<R>(
        &mut self,
        original: Address,
        key: [u8; 32],
        choice: u8,
        context: &HandlerContext,
    ) -> Result<HandlerResult<R>, DispatchError> {
        let now = staking_time(context)?;
        let reject = |e: VoteError| DispatchError::Rejected(e.native_tag());
        let proposal = self
            .proposals
            .get(&key)
            .ok_or(reject(VoteError::ProposalDoesNotExist))?;
        if now > proposal.end_time {
            return Err(reject(VoteError::VotingEnded));
        }
        if proposal.votes.contains_key(&original) {
            return Err(reject(VoteError::AlreadyVoted));
        }
        let mut weight = self.vote_amount(&original);
        if weight == 0 {
            return Err(reject(VoteError::InsufficientDelegations));
        }
        if let Some(rows) = self.staking.user_delegations.get_mut(&original) {
            for row in rows.values_mut() {
                row.locked_until = row.locked_until.max(proposal.end_time);
            }
        }
        if let Some(&until) = self.staking_locks.get(&original) {
            if now < until {
                weight = apply_long_term_vote_boost(weight);
            } else {
                self.staking_locks.remove(&original);
            }
        }
        self.proposals
            .get_mut(&key)
            .unwrap()
            .votes
            .insert(original, RecordedVote { weight, choice });
        Ok(HandlerResult::Success)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn duplicate_excluded_address_is_subtracted_once() {
        let mut state = AccountState::default();
        let excluded_user = [0x42; 20];
        state.staking.user_balances.insert(excluded_user, 300);
        let supply = |excluded| ProposalSupply {
            token: 0,
            issued: 1_000,
            removed: 0,
            excluded,
            staking_deduction: 0,
        };
        // One listing: base = 1000 - (spot 100 + liquid 300) = 600.
        assert_eq!(
            state
                .proposal_base(&supply(vec![(excluded_user, 100)]))
                .unwrap(),
            600
        );
        // The same account listed twice must not be subtracted twice
        // (that would give a base of 200 and a third of the threshold).
        assert_eq!(
            state
                .proposal_base(&supply(vec![(excluded_user, 100), (excluded_user, 100)]))
                .unwrap(),
            600
        );
        // A distinct second excluded account still subtracts.
        assert_eq!(
            state
                .proposal_base(&supply(vec![(excluded_user, 100), ([0x43; 20], 50)]))
                .unwrap(),
            550
        );
    }
}
