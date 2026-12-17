//! Offline projection of the 0x2e07f73 missing-batch path.
pub mod state;
use super::{
    BlockProposerProvider, HotStuffVoteState, ProposalStep, RoundState, TryVoteOutcome,
    VoteMembership, batch_lookup::BatchStore,
};

/// Initialized prefix of a 0x178-byte action. The trailing union is opaque.
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub struct RequestAction {
    pub tag: u64,
    pub hash: [u8; 32],
    pub word: u64,
}

/// The callback models 0x2e20050 with its time and state supplied by the
/// caller. A successful result carries the word read from store + 0x2c8.
pub struct VoteRequests<'a, F> {
    pub decide: F,
    pub actions: &'a mut Vec<RequestAction>,
}

impl HotStuffVoteState {
    /// Like try_vote_from_store, also append the request action if accepted.
    /// Block hashes must be the projected outputs of 0x57e8d40.
    pub fn try_vote_with_requests<P: BlockProposerProvider>(
        &mut self,
        rounds: &RoundState,
        now_nanos: u64,
        active: &impl VoteMembership,
        proposers: &P,
        store: &BatchStore,
        mut resolve_size: impl FnMut(u64) -> u64,
        mut requests: VoteRequests<'_, impl FnMut([u8; 32], u8) -> Option<u64>>,
    ) -> TryVoteOutcome<P::Error> {
        self.vote_with_lookup(
            rounds,
            now_nanos,
            active,
            proposers,
            |_, key| store.lookup(key),
            |batch| resolve_size(batch.backing),
            |hash| requests.submit(hash, 3),
        )
    }
}

impl<F: FnMut([u8; 32], u8) -> Option<u64>> VoteRequests<'_, F> {
    fn submit(&mut self, hash: [u8; 32], reason: u8) {
        if let Some(word) = (self.decide)(hash, reason) {
            self.actions.push(RequestAction {
                tag: 0x8000_0000_0000_0007,
                hash,
                word,
            });
        }
    }

    /// Continue the proposal's missing ancestor branch at 0x2e1442d.
    pub fn submit_proposal<E>(&mut self, step: &ProposalStep<E>) {
        if let ProposalStep::RequestAncestor { hash, argument } = step {
            self.submit(*hash, *argument as u8);
        }
    }
}
