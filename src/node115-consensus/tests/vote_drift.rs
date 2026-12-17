use node115_consensus::{
    Address, BlockProposerProvider, GENESIS_HASH, HotStuffVoteState, PendingBlockHeader,
    RoundState, TryVoteOutcome,
};
use std::collections::BTreeSet;

struct Leader;
impl BlockProposerProvider for Leader {
    type Error = ();
    fn proposer_for_block(&self, _: u64, _: u64) -> Result<Address, ()> {
        Ok([2; 20])
    }
}

fn check(timestamp: u64, now: u64, accepted: bool) -> TryVoteOutcome<()> {
    let mut state = HotStuffVoteState::default();
    let block = PendingBlockHeader {
        block_hash: [3; 32],
        parent_hash: GENESIS_HASH,
        parent_round: 0,
        block_round: 1,
        validator_set_round: 0,
        timestamp_nanos: timestamp,
        tx_hashes: vec![],
    };
    state.pending_blocks.insert(block.block_hash, block);
    let result = state.try_vote(
        &RoundState::new([1; 20], 1),
        now,
        &BTreeSet::from([[1; 20]]),
        &Leader,
    );
    assert_eq!(
        matches!(result, TryVoteOutcome::VoteEmitted { .. }),
        accepted,
        "{timestamp} vs {now}: {result:?}"
    );
    if !accepted {
        assert_eq!((state.last_voted_round, state.min_vote_time_nanos), (0, 0));
    }
    result
}

#[test]
fn absolute_seconds_boundary_across_midnight() {
    let midnight = 86_400_000_000_000;
    for (delta, accepted) in [
        (3_499_999_999, true),
        (3_500_000_000, true),
        (3_500_000_001, false),
    ] {
        check(midnight, midnight - delta, accepted);
        check(midnight - delta, midnight, accepted);
    }
}

#[test]
fn large_absolute_timestamps_keep_nanosecond_precision() {
    let delta = 3_500_000_001;
    let earlier = u64::MAX - delta;
    assert_eq!(
        check(earlier, u64::MAX, false),
        TryVoteOutcome::BlockTooFarInPast { drift_nanos: delta }
    );
    assert_eq!(
        check(u64::MAX, earlier, false),
        TryVoteOutcome::BlockTooFarInFuture { drift_nanos: delta }
    );
    check(earlier + 1, u64::MAX, true);
}
