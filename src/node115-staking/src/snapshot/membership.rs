//! Staking signer gate (0x3c3b2b0) and CSigner wrapper (0x2b70940).
use super::history::StakeHistory;
use crate::{
    ActiveValidatorStake, Address, DelegationState, JailingAction, JailingError, JailingTime,
    ValidatorLifecycleState,
};
use std::collections::BTreeMap;

/// Fields consumed by 0x4224b30 in a resolved history value.
#[derive(Default)]
pub struct StakeRow {
    pub limit: Option<usize>,
    pub active: BTreeMap<Address, ActiveValidatorStake>,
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
