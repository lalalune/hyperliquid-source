use node115_consensus::round_progression::{PACKED_UNIX_EPOCH, packed_from_unix_nanos};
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

/// Vote on a block at `timestamp` with the packed clock at `now`, both Unix nanoseconds.
fn check(timestamp: u64, now: u64, accepted: bool) -> TryVoteOutcome<()> {
    let mut state = HotStuffVoteState::default();
    let block = PendingBlockHeader {
        block_hash: [3; 32],
        parent_hash: GENESIS_HASH,
        parent_round: 0,
        block_round: 1,
        validator_set_round: 0,
        time: packed_from_unix_nanos(timestamp),
        tx_hashes: vec![],
    };
    state.pending_blocks.insert(block.block_hash, block);
    let mut rounds = RoundState::<u64>::new([1; 20], 1);
    rounds.clock = packed_from_unix_nanos(now);
    let result = state.try_vote(&mut rounds, &BTreeSet::from([[1; 20]]), &Leader);
    assert_eq!(
        matches!(result, TryVoteOutcome::VoteEmitted { .. }),
        accepted,
        "{timestamp} vs {now}: {result:?}"
    );
    if !accepted {
        assert_eq!(
            (rounds.last_voted_round, rounds.min_vote_time),
            (0, PACKED_UNIX_EPOCH)
        );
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

/// A clock inside a leap second (nanoseconds of at least 1e9) counts the leap second toward a
/// later block second, as chrono's `signed_duration_since` (0x162a290) does.
#[test]
fn leap_second_clock_counts_toward_later_second() {
    let day = 20_000 * 86_400_000_000_000;
    let leap = |secs, nanos| {
        let (date, _, _) = packed_from_unix_nanos(day);
        (date, secs, nanos)
    };
    for (clock, block_secs, block_nanos, accepted) in [
        (leap(59, 1_500_000_000), 63, 0, true),
        (leap(59, 1_500_000_000), 63, 1, false),
        (leap(59, 1_000_000_000), 62, 500_000_000, true),
        (leap(59, 1_000_000_000), 62, 500_000_001, false),
    ] {
        let mut state = HotStuffVoteState::default();
        let block = PendingBlockHeader {
            block_hash: [3; 32],
            parent_hash: GENESIS_HASH,
            parent_round: 0,
            block_round: 1,
            validator_set_round: 0,
            time: packed_from_unix_nanos(day + block_secs * 1_000_000_000 + block_nanos),
            tx_hashes: vec![],
        };
        state.pending_blocks.insert(block.block_hash, block);
        let mut rounds = RoundState::<u64>::new([1; 20], 1);
        rounds.clock = clock;
        let result = state.try_vote(&mut rounds, &BTreeSet::from([[1; 20]]), &Leader);
        assert_eq!(
            matches!(result, TryVoteOutcome::VoteEmitted { .. }),
            accepted,
            "{clock:?} vs {block_secs}.{block_nanos}: {result:?}"
        );
    }
}
