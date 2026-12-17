//! State step of VoteEthFinalizedWithdrawal at 0x44d7b10
//! (`0x44d7b10..0x44d7f07`, `l1/src/bridge2.rs` 177:40 and 178:45).
//!
//! The step reads the action by value, gates the amount, resolves the signer
//! in the active epoch and requires the exact pending request. Only a vote
//! that decides the withdrawal changes the other three owner tables.
//! Evidence: `research/work-items/RE-011-node115-bridge-identity-batch-16/`.

use crate::finalized_withdrawal::AMOUNT_LIMIT;

/// The 88-byte action payload at RDX.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(C)]
pub struct FinalizationAction {
    pub hash: [u8; 32],
    pub nonce: u64,
    pub amount: u64,
    pub user: [u8; 20],
    pub destination: [u8; 20],
}

/// Outer key of owner +0x98. `0x35be450` compares the 20 address bytes
/// before the word.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct WithdrawalKey {
    pub user: [u8; 20],
    pub nonce: u64,
}

/// Inner key of a pending withdrawal, with the same order in `0x35be980`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct WithdrawalTerms {
    pub destination: [u8; 20],
    pub amount: u64,
}

/// Owner tables and helpers the step reaches, in native call order.
pub trait FinalizationStore {
    type History;
    type Time;
    type Error;
    /// Result of the last insertion. The step never inspects it.
    type Replaced;

    /// Word 0x154 with the rejected amount at +8.
    fn amount_out_of_range(amount: u64) -> Self::Error;
    /// Word 0x94.
    fn missing_request() -> Self::Error;
    /// `0x36ca5b0` through slot `0x64e6478`, for the active epoch.
    fn validator(history: &Self::History, signer: &[u8; 20]) -> Result<[u8; 32], Self::Error>;
    /// Whether owner +0x80 holds these exact terms under this key.
    fn is_pending(&self, key: WithdrawalKey, terms: WithdrawalTerms) -> bool;
    /// `0x3f0eb10` on owner +0xb8. A decision returns its own key and hash.
    fn vote(
        &mut self,
        key: &WithdrawalKey,
        hash: &[u8; 32],
        validator: [u8; 32],
        history: &Self::History,
    ) -> Option<(WithdrawalKey, [u8; 32])>;
    /// `0x3689fd0` on owner +0x80.
    fn remove_signatures(&mut self, key: &WithdrawalKey);
    /// `0x36898b0` on owner +0xb8.
    fn remove_votes(&mut self, key: &WithdrawalKey);
    /// `0x3ce0ac0` on owner +0x1a0.
    fn finish(&mut self, key: &WithdrawalKey, time: &Self::Time) -> Self::Replaced;
}

/// `Ok(None)` is an accepted vote without a decision. `Ok(Some(hash))`
/// reports the decided hash after both removals and the time insertion.
/// Every error returns before the owner changes.
#[inline]
pub fn vote_finalized_withdrawal<S: FinalizationStore>(
    store: &mut S,
    action: &FinalizationAction,
    signer: &[u8; 20],
    history: &S::History,
    time: &S::Time,
) -> Result<Option<[u8; 32]>, S::Error> {
    // Binding order sets the order of the native loads.
    let FinalizationAction {
        nonce,
        amount,
        user,
        destination,
        hash,
    } = *action;
    if !(amount < AMOUNT_LIMIT) {
        return Err(S::amount_out_of_range(amount));
    }
    let validator = S::validator(history, signer)?;
    let key = WithdrawalKey { user, nonce };
    let terms = WithdrawalTerms {
        destination,
        amount,
    };
    if !store.is_pending(key, terms) {
        return Err(S::missing_request());
    }
    let decision = store.vote(&key, &hash, validator, history);
    match decision {
        None => Ok(None),
        Some((key, hash)) => {
            store.remove_signatures(&key);
            store.remove_votes(&key);
            let _replaced = store.finish(&key, time);
            Ok(Some(hash))
        }
    }
}
