use node115_consensus::round_progression::packed_from_unix_nanos;
use node115_consensus::{
    Address, BlockProposerProvider, GENESIS_HASH, HotStuffVoteState, PendingBlockHeader,
    RoundState, TryVoteOutcome,
};
struct Leader;
impl BlockProposerProvider for Leader {
    type Error = ();
    fn proposer_for_block(&self, _: u64, _: u64) -> Result<Address, ()> {
        Ok([7; 20])
    }
}
fn header(key: u8, round: u64) -> PendingBlockHeader {
    let mut block_hash = [4; 32];
    block_hash[31] = key;
    PendingBlockHeader {
        block_hash,
        parent_hash: GENESIS_HASH,
        parent_round: round - 1,
        block_round: round,
        validator_set_round: 1,
        time: packed_from_unix_nanos(round),
        tx_hashes: vec![],
    }
}
fn vote(state: &mut HotStuffVoteState, round: u64) -> TryVoteOutcome<()> {
    vote_in(state, &mut RoundState::new([1; 20], round))
}
fn vote_in(state: &mut HotStuffVoteState, rounds: &mut RoundState) -> TryVoteOutcome<()> {
    state.try_vote(
        rounds,
        &std::collections::BTreeSet::from([[1; 20]]),
        &Leader,
    )
}
#[test]
fn every_split_chooses_first_live_match_and_resolves_parent() {
    for head in 0..6 {
        let parent = header(1, 2);
        let mut first = header(127, 3);
        first.parent_hash = parent.block_hash;
        let expected = first.block_hash;
        let mut slots = vec![
            parent,
            first,
            header(128, 3),
            header(255, 4),
            header(0, 3),
            header(5, 9),
        ];
        slots.rotate_right(head);
        for start in [head, head + 6] {
            let mut state = HotStuffVoteState::default();
            state.load_pending_ring(&slots, start, 4).unwrap();
            assert_eq!(vote(&mut state, 9), TryVoteOutcome::NoBlockForCurrentRound);
            assert!(
                matches!(vote(&mut state,3), TryVoteOutcome::VoteEmitted{block_hash,..} if block_hash==expected)
            );
        }
    }
}
#[test]
fn failed_first_match_never_falls_through() {
    let mut state = HotStuffVoteState::default();
    let mut first = header(1, u64::MAX);
    first.tx_hashes.push([6; 32]);
    let other = header(2, u64::MAX);
    state.pending_blocks.insert(other.block_hash, other.clone());
    state.pending_blocks.insert(first.block_hash, first.clone());
    for ring in [false, true] {
        if ring {
            state
                .load_pending_ring(&[other.clone(), first.clone()], 1, 2)
                .unwrap();
        }
        let mut rounds = RoundState::new([1; 20], u64::MAX);
        assert_eq!(
            vote_in(&mut state, &mut rounds),
            TryVoteOutcome::MissingTxBatch([6; 32])
        );
        assert_eq!(rounds.last_voted_round, 0);
    }
}
#[test]
fn invalid_ring_does_not_replace_snapshot() {
    let mut state = HotStuffVoteState::default();
    let rows = [header(1, 1), header(2, 2)];
    state.load_pending_ring(&rows, 0, 2).unwrap();
    for (head, len) in [(1, 2), (0, 3), (4, 1), (usize::MAX, 1)] {
        assert!(state.load_pending_ring(&rows, head, len).is_none());
    }
    assert!(
        state
            .load_pending_ring(&[header(1, 1), header(1, 2)], 0, 2)
            .is_none()
    );
    assert_eq!(state.pending_blocks.len(), 2);
    state.load_pending_ring(&[], 0, 0).unwrap();
    assert_eq!(vote(&mut state, 2), TryVoteOutcome::NoBlockForCurrentRound);
}
