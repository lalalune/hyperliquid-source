//! State step of the validator set finalization vote at 0x44d7f10
//! (`0x44d7f10..0x44d83e2`, `l1/src/bridge2.rs` 385:43).
//!
//! The step resolves the signer in the active epoch, checks the proposed set
//! and compares it with the recorded set of its epoch. Only a vote that
//! decides a later epoch advances the history and prunes signatures.
//! Evidence: `research/work-items/RE-011-node115-bridge-identity-batch-17/`.

pub mod epoch_set;
pub mod members;

pub use epoch_set::{Epoch, EpochSet};
use epoch_set::{checked, require_recorded};

/// The action payload, passed by address in RDX and consumed by the step.
#[derive(Clone, Debug, PartialEq, Eq)]
#[repr(C)]
pub struct SetFinalizationAction<M> {
    pub set: EpochSet<M>,
}

/// Owner tables and helpers the step reaches, in native call order.
pub trait SetFinalizationStore {
    type History;
    type Members: PartialEq;
    type Error;

    /// Active epoch at history +0x58.
    fn active_epoch(history: &Self::History) -> u64;
    /// `0x36ca5b0` through slot `0x64e6478`.
    fn validator(
        history: &Self::History,
        signer: &[u8; 20],
        epoch: u64,
    ) -> Result<[u8; 32], Self::Error>;
    /// `0x364cc80` through slot `0x64e8cb8`.
    fn check(set: &EpochSet<Self::Members>) -> Result<(), Self::Error>;
    /// `0x36c7b30` through slot `0x64e8fa8`.
    fn recorded_set(
        history: &Self::History,
        epoch: u64,
    ) -> Result<EpochSet<Self::Members>, Self::Error>;
    /// Word 0x37.
    fn set_mismatch() -> Self::Error;
    /// `0x3f0e920` on owner +0x128. The step tests only whether it decided.
    fn vote(&mut self, epoch: u64, validator: [u8; 32], history: &Self::History) -> Option<u64>;
    /// Forces the lazy static at `0x64f01c0`, then stores history +0x58.
    fn activate(history: &mut Self::History, epoch: u64);
    /// `0x368a570` on owner +0xf0.
    fn prune_signatures(&mut self, epoch: u64);
}

/// An epoch at or below the active one is accepted without a vote.
/// Every error returns before the owner or the history changes.
pub fn vote_finalized_validator_set<S: SetFinalizationStore>(
    store: &mut S,
    action: SetFinalizationAction<S::Members>,
    signer: &[u8; 20],
    history: &mut S::History,
) -> Result<(), S::Error> {
    let active = S::active_epoch(history);
    let validator = S::validator(history, signer, active)?;
    let SetFinalizationAction { set } = action;
    let set = checked::<S>(set)?;
    require_recorded::<S>(&set, history)?;
    let epoch = set.epoch;
    if epoch > active && store.vote(epoch, validator, history).is_some() {
        S::activate(history, epoch);
        store.prune_signatures(epoch);
    }
    Ok(())
}
