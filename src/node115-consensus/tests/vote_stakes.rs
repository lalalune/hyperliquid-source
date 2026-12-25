use node115_consensus::{
    Address, BlockProposerProvider, GENESIS_HASH, HotStuffVoteState, PendingBlockHeader,
    RoundState, TryVoteOutcome,
    nested_certificate::{
        history::{Rounds, StakeHistory},
        stake::{StakeMap, StakeSet},
    },
    round_progression::{PACKED_UNIX_EPOCH, packed_from_unix_nanos},
    stake_predicate::Row,
};

struct Leader;
impl BlockProposerProvider for Leader {
    type Error = ();
    fn proposer_for_block(&self, _: u64, _: u64) -> Result<Address, ()> {
        Ok([7; 20])
    }
}

const ME: Address = [1; 20];

fn snapshot(member: bool, ring: bool) -> StakeSet {
    let mut key = ME;
    if !member {
        key[19] += 1;
    }
    let stakes = if ring {
        StakeMap::ring(
            vec![
                Row { key, weight: 0 },
                Row {
                    key: ME,
                    weight: 99,
                }, // spare capacity
                Row {
                    key: [0; 20],
                    weight: 1,
                },
            ],
            2,
            2,
        )
        .unwrap()
    } else {
        StakeMap::tree([([0; 20], 1), (key, 0)])
    };
    // Deliberately disagree with the count index.
    StakeSet {
        stakes,
        validators: if member {
            Default::default()
        } else {
            [ME].into()
        },
        validator_count: 1,
    }
}

fn attempt(history: &StakeHistory, lookup: u64, timeout: bool) -> TryVoteOutcome<()> {
    let mut state = HotStuffVoteState::default();
    let mut round = RoundState::<u64>::new(ME, 3000);
    round.timed_out_this_round = timeout;
    state.pending_blocks.insert(
        [4; 32],
        PendingBlockHeader {
            block_hash: [4; 32],
            parent_hash: GENESIS_HASH,
            parent_round: 2999,
            block_round: 3000,
            validator_set_round: lookup,
            time: packed_from_unix_nanos(5),
            tx_hashes: vec![],
        },
    );
    let result = state.try_vote(&mut round, history, &Leader);
    if !matches!(result, TryVoteOutcome::VoteEmitted { .. }) {
        assert_eq!(
            (round.last_voted_round, round.min_vote_time),
            (0, PACKED_UNIX_EPOCH)
        );
    }
    result
}

#[test]
fn vote_uses_delayed_stakes_and_full_key_even_at_zero_weight() {
    for ring in [true, false] {
        let old = (10, snapshot(false, ring));
        let new = (1810, snapshot(true, ring));
        let later = (1811, snapshot(false, ring));
        let rows = if ring {
            Rounds::ring(vec![new, later, old], 2, 3).unwrap()
        } else {
            Rounds::tree([old, new, later])
        };
        let history = StakeHistory::new(rows, 10, 0, u64::MAX);
        assert_eq!(
            attempt(&history, 2009, false),
            TryVoteOutcome::NotInActiveStakeSet
        );
        assert_eq!(history.warnings.get(), u64::MAX);
        assert!(matches!(
            attempt(&history, 2010, false),
            TryVoteOutcome::VoteEmitted { .. }
        ));
        assert_eq!(history.warnings.get(), 0);
        assert_eq!(
            attempt(&history, 2011, true),
            TryVoteOutcome::NotInActiveStakeSet
        );
        assert_eq!(
            attempt(&history, 2010, true),
            TryVoteOutcome::AlreadyTimedOutInRound
        );
        assert_eq!(history.warnings.get(), 2);
    }
}

#[test]
fn missing_snapshot_precedes_timeout() {
    let history = StakeHistory::new(Rounds::tree([]), 10, 0, 0);
    assert_eq!(
        attempt(&history, 2010, true),
        TryVoteOutcome::MissingStakeSet { round: 2010 }
    );
    assert_eq!(history.warnings.get(), 1);
}
