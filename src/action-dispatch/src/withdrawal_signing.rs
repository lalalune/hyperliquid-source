//! ValidatorSignWithdrawal, arm 41. The checks at 0x44d7210 precede any
//! mutation of the tracker at 0x368acd0. All inputs are detached from the ELF.
use crate::{
    accounts::AccountState,
    digest_vote::verify_signer,
    selection::{DispatchError, HandlerContext, HandlerResult},
};
use action_wire::{rmp_signable::exchange_agent_digest, Address};
use bridge::{canonical_bridge2_address, BridgeRequest, BridgeRequestKey};
use global_constants::ChainName;
use node115_staking::{SnapshotStore, ValidatorKey, STATUS_MISSING_EPOCH, STATUS_NOT_VALIDATOR};
use std::collections::BTreeMap;

/// The inner key at 0x35be980 compares all 20 address bytes before the word.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Withdrawal {
    pub recipient: Address,
    pub amount: u64,
}

/// An existing request's candidates and their signatures. The outer handler
/// requires both keys to exist and never creates a withdrawal from a vote.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct WithdrawalVotes {
    pub selected: Option<Withdrawal>,
    pub candidates: BTreeMap<Withdrawal, BTreeMap<ValidatorKey, [u8; 65]>>,
}

impl Withdrawal {
    /// Tag 5 at 0x44d72ed. The bridge supplies its own Agent source and chain
    /// ID even when another action on the same chain would use the L1 domain.
    pub fn digest(
        &self,
        key: &BridgeRequestKey,
        context: &HandlerContext,
    ) -> Result<[u8; 32], DispatchError> {
        let mode = context.mode_b9a;
        let chain = ChainName::from_tag(mode).ok_or(DispatchError::InvalidChain(mode))?;
        let contract = canonical_bridge2_address(chain)
            .or(context.local_bridge_contract)
            .ok_or(DispatchError::MissingBridgeContract)?;
        let request = BridgeRequest::RequestWithdrawal {
            user: key.address,
            destination: self.recipient,
            usd: self.amount,
            nonce: key.word,
        };
        let agent = request.to_agent_payload(chain, &contract);
        Ok(exchange_agent_digest(
            agent.source,
            agent.connection_id,
            agent.arb_chain_id,
        ))
    }
}

impl WithdrawalVotes {
    fn record(
        &mut self,
        request: Withdrawal,
        validator: ValidatorKey,
        signature: [u8; 65],
        snapshots: &SnapshotStore,
    ) -> Result<(), DispatchError> {
        let votes = self
            .candidates
            .get_mut(&request)
            .ok_or(DispatchError::Rejected(0x94))?;
        if let Some(selected) = self.selected {
            // 0x368b1d6 compares an existing selection before reaching +0x28.
            if selected == request {
                votes.insert(validator, signature);
            }
            return Ok(());
        }
        let quorum = |votes: &BTreeMap<ValidatorKey, [u8; 65]>| {
            snapshots
                .active_epoch_has_quorum(votes.keys().copied())
                .map_err(|_| DispatchError::Rejected(STATUS_MISSING_EPOCH))
        };
        let before = quorum(votes)?;
        votes.insert(validator, signature);
        if !before && quorum(votes)? {
            // 0x368b49d writes Some(request). The caller drops the returned clone.
            self.selected = Some(request);
        }
        Ok(())
    }
}

impl AccountState {
    pub(crate) fn sign_withdrawal<R>(
        &mut self,
        original: Address,
        payload: &[u8],
        context: &HandlerContext,
    ) -> Result<HandlerResult<R>, DispatchError> {
        use DispatchError::Rejected;
        let p = payload.get(..0x80).ok_or(DispatchError::Truncated)?;
        let key = BridgeRequestKey {
            word: u64::from_le_bytes(p[8..16].try_into().unwrap()),
            address: p[0x58..0x6c].try_into().unwrap(),
        };
        let request = Withdrawal {
            amount: u64::from_le_bytes(p[..8].try_into().unwrap()),
            recipient: p[0x6c..0x80].try_into().unwrap(),
        };
        // 0x1536abe reads v at byte 64. The remaining seven bytes are padding.
        let signature = p[0x10..0x51].try_into().unwrap();
        verify_signer(&signature, &request.digest(&key, context)?, original)?;
        let snapshots = crate::force_epoch::selected(self.epochs.as_ref(), &context.snapshots);
        let active = snapshots
            .snapshot_for_epoch(snapshots.active_epoch)
            .map_err(|_| Rejected(STATUS_MISSING_EPOCH))?;
        let validator = active
            .key_for_signer(&original)
            .ok_or(Rejected(STATUS_NOT_VALIDATOR))?;
        self.bridge_withdrawals
            .get_mut(&key)
            .ok_or(Rejected(0x94))?
            .record(request, validator, signature, &snapshots)?;
        Ok(HandlerResult::Success)
    }
}

impl AccountState {
    /// VoteEthFinalizedWithdrawal, 0x2c08451 -> 0x2c02dd0. The amount
    /// has passed the entry bound. The signer is the original caller.
    pub(crate) fn finalize_withdrawal<R>(
        &mut self,
        signer: Address,
        input: &[u8; 88],
        context: &HandlerContext,
        has_dex_zero: bool,
    ) -> Result<HandlerResult<R>, DispatchError> {
        use DispatchError::Rejected;
        let snapshots = crate::force_epoch::selected(self.epochs.as_ref(), &context.snapshots);
        let active = snapshots
            .snapshot_for_epoch(snapshots.active_epoch)
            .map_err(|_| Rejected(STATUS_MISSING_EPOCH))?;
        let validator = active
            .key_for_signer(&signer)
            .ok_or(Rejected(STATUS_NOT_VALIDATOR))?;
        // Both lookups use the same request rows as ValidatorSignWithdrawal.
        let key = BridgeRequestKey {
            word: u64::from_le_bytes(input[32..40].try_into().unwrap()),
            address: input[48..68].try_into().unwrap(),
        };
        let request = Withdrawal {
            amount: u64::from_le_bytes(input[40..48].try_into().unwrap()),
            recipient: input[68..].try_into().unwrap(),
        };
        if !self
            .bridge_withdrawals
            .get(&key)
            .is_some_and(|row| row.candidates.contains_key(&request))
        {
            return Err(Rejected(0x94));
        }
        let (days, seconds, nanos) = context.now.ok_or(DispatchError::MissingTime)?.parts();
        let mut time = [0; 12];
        let date = node115_daycount_date::node115_date_from_ce_days(days);
        time[..4].copy_from_slice(&date.to_le_bytes());
        time[4..8].copy_from_slice(&seconds.to_le_bytes());
        time[8..].copy_from_slice(&nanos.to_le_bytes());
        let mut tagged_lookup = [1; 33];
        tagged_lookup[1..].copy_from_slice(&validator);
        let handoff = bridge::state::WithdrawalHandoff {
            key,
            prefix: input[..32].try_into().unwrap(),
            tagged_lookup,
        };
        let mut result = [0; 112];
        handoff.vote_and_finish(
            &mut self.finalization_votes,
            snapshots.as_ref(),
            |key| {
                self.bridge_withdrawals.remove(key);
            },
            |key| {
                self.finished_withdrawals.insert(key.clone(), time);
            },
            &mut result,
        );
        // 0x2c02e9e requires DEX 0 only after a decision. The sink at
        // 0x3fbb2a0 discards the delta. Surface the native panic as a stop.
        if result[2] == 1 && !has_dex_zero {
            return Err(DispatchError::MissingDexRoot);
        }
        Ok(HandlerResult::Success)
    }
}
