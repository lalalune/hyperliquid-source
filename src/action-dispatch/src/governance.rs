//! Node #115 central arms 49 and 50, after common admission and the mode gate.
//! Timestamps use the staking model's CE day, second and nanosecond ordering.
use crate::{
    accounts::{staking_chain, staking_time, AccountState},
    selection::{ActionView, DispatchError, HandlerContext, HandlerResult},
};
use action_wire::Address;
use node115_staking::{
    apply_long_term_vote_boost, validate_proposal_creation, JailingTime, ProposalKind,
    RecordedVote, VoteError,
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
    /// Ordered rows after the spot lookups. The token's address tree,
    /// two fixed entries and an optional token-specific entry feed one
    /// loop at 0x3c48018. Preserve multiplicity across those sources.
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
    /// Proposal record +0x78: payload category byte +0x59, copied by 0x2484b11 and 0x3c34f2c.
    pub kind: ProposalKind,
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

    fn proposal_base(
        &self,
        supply: &ProposalSupply,
        report_underflow: Option<fn()>,
    ) -> Result<u64, DispatchError> {
        let overflow = DispatchError::Rejected(0xc3);
        let mut excluded = 0u64;
        for (user, spot) in &supply.excluded {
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
        // 0x3c47daf and 0x3c4837e floor silently. Only the borrow at
        // 0x3c483f3 reports, before either proposal string is checked.
        let remaining = supply
            .issued
            .saturating_sub(supply.removed)
            .saturating_sub(excluded);
        Ok(remaining
            .checked_sub(supply.staking_deduction)
            .unwrap_or_else(|| {
                if let Some(report) = report_underflow {
                    report();
                }
                0
            }))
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
            context.report_proposal_supply_underflow,
        )?;
        let title = action.text(8)?;
        let description = std::str::from_utf8(action.bounded_string(0x20, 1000)?)
            .map_err(|_| DispatchError::InvalidText(0x20))?;
        // Payload +0x59 is the category index the wire decoder produces (0..=3). 0x3c348b0
        // indexes the quorum table 0x457660 with it unchecked; other bytes are not modelled.
        let kind = match *action.bytes.get(0x61).ok_or(DispatchError::Truncated)? {
            0 => ProposalKind::Kind0,
            1 => ProposalKind::Kind1,
            2 => ProposalKind::Kind2,
            3 => ProposalKind::Kind3,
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
            kind.long_window(),
        )
        .map_err(|e| DispatchError::Rejected(e.native_tag()))?;
        // The fallback cursor at 0x4679d0 is the last representable instant.
        let end_time = end.min(JailingTime::new(95_745_399, 86_399, 999_999_999));
        // 0x3c34df5 converts the unsigned base to binary64 and multiplies by
        // 0x457660[kind] (0.05, 0.1, 0.05, 0.1); categories 2 and 3 take the long window.
        let threshold = kind.quorum(base);
        self.proposals.insert(
            key,
            Proposal {
                proposer: original,
                title: title.into(),
                description: description.into(),
                end_time,
                votes: BTreeMap::new(),
                threshold,
                kind,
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
mod supply_projection {
    use super::*;

    #[test]
    fn checks_each_emitted_amount_even_after_a_repeated_key() {
        let mut state = AccountState::default();
        let user = [1; 20];
        state.staking.user_balances.insert(user, 30);
        let mut supply = ProposalSupply {
            issued: 1000,
            excluded: vec![(user, 50), ([2; 20], 10), ([3; 20], 0)],
            ..ProposalSupply::default()
        };
        assert_eq!(state.proposal_base(&supply, None), Ok(910));

        // Synthetic iterator output at this private projection boundary.
        // The native running sum at 0x3c48304 has no address lookup.
        supply.excluded.push((user, 50));
        assert_eq!(state.proposal_base(&supply, None), Ok(830));

        let half = ([4; 20], 1u64 << 63);
        supply.excluded = vec![half, half];
        assert_eq!(
            state.proposal_base(&supply, None),
            Err(DispatchError::Rejected(0xc3))
        );
    }
}
