//! Offline projection of the 0x2e07f73 batch and 0x2e08282 parent miss paths.
pub mod state;
use super::{
    BlockProposerProvider, HotStuffVoteState, ProposalStep, RoundState, TryVoteOutcome,
    VoteMembership, batch_lookup::BatchStore,
};
use crate::round_progression::OutboundMessageKind;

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
    pub fn try_vote_with_requests<Q, P: BlockProposerProvider>(
        &mut self,
        rounds: &mut RoundState<Q>,
        active: &impl VoteMembership,
        proposers: &P,
        store: &BatchStore,
        mut resolve_size: impl FnMut(u64) -> u64,
        mut requests: VoteRequests<'_, impl FnMut([u8; 32], u8) -> Option<u64>>,
    ) -> TryVoteOutcome<P::Error> {
        self.vote_with_lookup(
            rounds,
            active,
            proposers,
            |_, key| store.lookup(key),
            |batch| resolve_size(batch.backing),
            |hash, reason| requests.submit(hash, reason),
        )
    }
}

impl<F: FnMut([u8; 32], u8) -> Option<u64>> VoteRequests<'_, F> {
    pub(crate) fn submit(&mut self, hash: [u8; 32], reason: u8) {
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

/// `0x2e20050` in the event handler: record the request and queue it unless it is pending or was
/// completed less than a second ago.
pub(super) fn request_block<Q>(
    book: &mut state::RequestBook,
    rounds: &mut RoundState<Q>,
    committed_round: u64,
    until_hash: [u8; 32],
    reason: u8,
) {
    let retry = |last| deadline(last, 1);
    if let Some(after_round) =
        state::decide(book, until_hash, reason, rounds.clock, committed_round, retry)
    {
        rounds.outbound.push(OutboundMessageKind::BlockRequest {
            until_hash,
            after_round,
        });
    }
}

fn deadline((date, seconds, nanos): state::RequestTime, delta: u32) -> state::RequestTime {
    use super::proposal_order::ProposalOrderKey;
    let ProposalOrderKey(d, s, n) = ProposalOrderKey(date, seconds, nanos).after_seconds(delta);
    (d, s, n)
}

/// One pending range in the diagnostic at 0x2e0ff5e. The writer at
/// 0x27860c0 emits the word at +32 before the 32 bytes at +0.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExpiredRequest {
    pub until_block_hash: [u8; 32],
    pub after_round: u64,
}

/// Both counts include completed entries. Only expired requests still
/// pending appear in the list, in request book order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PruneReport {
    pub before: usize,
    pub after: usize,
    pub pending: Vec<ExpiredRequest>,
}

/// End-of-step sweep at 0x2e0f986. Supply valid packed timestamps and
/// retain `last_sweep` across calls, independently of the request book.
/// A first pass (absent date) or a clock strictly past the 60-second
/// gate returns a report, even if the book is empty. The 30-second
/// lifetime starts at the accepted request, including for completed rows.
pub fn prune_if_due(
    book: &mut state::RequestBook,
    last_sweep: &mut Option<state::RequestTime>,
    now: state::RequestTime,
) -> Option<PruneReport> {
    if let Some(last) = *last_sweep
        && last.0 != 0
        && now <= deadline(last, 60)
    {
        return None;
    }
    *last_sweep = Some(now);
    let before = book.len();
    let mut pending = Vec::new();
    book.retain(|&hash, entry| {
        if now <= deadline(entry.requested_at, 30) {
            return true;
        }
        if entry.pending {
            pending.push(ExpiredRequest {
                until_block_hash: hash,
                after_round: entry.word,
            });
        }
        false
    });
    Some(PruneReport {
        before,
        after: book.len(),
        pending,
    })
}

/// Request sink for a single state clock and store word. Both the clock and
/// saved completion times must be valid packed dates and times. At 0x2e20527
/// the retry delay is one second, measured from completion, not submission.
pub fn timed_requests<'a>(
    book: &'a mut state::RequestBook,
    actions: &'a mut Vec<RequestAction>,
    now: state::RequestTime,
    word: u64,
) -> VoteRequests<'a, impl FnMut([u8; 32], u8) -> Option<u64> + 'a> {
    VoteRequests {
        actions,
        decide: move |hash, reason| {
            state::decide(book, hash, reason, now, word, |last| deadline(last, 1))
        },
    }
}
