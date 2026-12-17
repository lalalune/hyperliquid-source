use node115_consensus::round_progression::{PACKED_UNIX_EPOCH, PackedDateTime};
use node115_consensus::{
    Address, BlockProposerProvider, GENESIS_HASH, HotStuffVoteState, MAX_BLOCK_TX_BYTES,
    PendingBlockHeader, RoundState, TryVoteOutcome,
};
use std::collections::BTreeSet;

struct Leader;
impl BlockProposerProvider for Leader {
    type Error = ();
    fn proposer_for_block(&self, _: u64, _: u64) -> Result<Address, ()> {
        Ok([7; 20])
    }
}

const BATCH: [u8; 32] = [9; 32];

/// Last voted round and earliest vote time before any vote: round 2, 3 ns after 1970.
const UNVOTED: (u64, PackedDateTime) = (2, (PACKED_UNIX_EPOCH.0, 0, 3));

/// Round 4 with pacing on and the clock 4 ns after 1970.
fn round_state() -> RoundState {
    let mut rounds = RoundState::new([1; 20], 4);
    (rounds.last_voted_round, rounds.min_vote_time) = UNVOTED;
    rounds.clock = (PACKED_UNIX_EPOCH.0, 0, 4);
    rounds.vote_pacing_enabled = true;
    rounds
}

fn chain() -> HotStuffVoteState {
    let mut state = HotStuffVoteState {
        committed_round: 1,
        ..Default::default()
    };
    for n in 1..=4u8 {
        let round = u64::from(n);
        let block = PendingBlockHeader {
            block_hash: [n; 32],
            parent_hash: if n == 1 { GENESIS_HASH } else { [n - 1; 32] },
            parent_round: round - 1,
            block_round: round,
            validator_set_round: 0,
            timestamp_nanos: round,
            tx_hashes: vec![],
        };
        state.pending_blocks.insert(block.block_hash, block);
    }
    state.local_tx_sizes.insert(BATCH, 1);
    state
        .pending_blocks
        .get_mut(&[4; 32])
        .unwrap()
        .tx_hashes
        .push(BATCH);
    state
}

fn vote(state: &mut HotStuffVoteState, rounds: &mut RoundState) -> TryVoteOutcome<()> {
    state.try_vote(rounds, &BTreeSet::from([[1; 20]]), &Leader)
}

#[test]
fn ancestor_hit_stops_vote_before_state_updates() {
    for n in [2, 3] {
        let mut state = chain();
        let mut rounds = round_state();
        state
            .pending_blocks
            .get_mut(&[n; 32])
            .unwrap()
            .tx_hashes
            .push(BATCH);
        let result = vote(&mut state, &mut rounds);
        assert_eq!(
            (rounds.last_voted_round, rounds.min_vote_time),
            UNVOTED,
            "{result:?}"
        );
    }
}

#[test]
fn committed_boundary_and_each_single_bit_miss_allow_vote() {
    for bit in 0..=256 {
        let mut state = chain();
        let mut rounds = round_state();
        let mut key = BATCH;
        let n = if bit == 256 {
            1
        } else {
            key[bit / 8] ^= 1 << (bit % 8);
            state.local_tx_sizes.insert(key, 1);
            2
        };
        state
            .pending_blocks
            .get_mut(&[n; 32])
            .unwrap()
            .tx_hashes
            .push(key);
        assert!(matches!(
            vote(&mut state, &mut rounds),
            TryVoteOutcome::VoteEmitted { .. }
        ));
    }
}

#[test]
fn later_ancestor_hit_precedes_final_size_check_but_follows_availability() {
    let mut state = chain();
    let mut rounds = round_state();
    let first = [8; 32];
    state
        .pending_blocks
        .get_mut(&[4; 32])
        .unwrap()
        .tx_hashes
        .insert(0, first);
    state
        .pending_blocks
        .get_mut(&[3; 32])
        .unwrap()
        .tx_hashes
        .push(BATCH);
    assert_eq!(
        vote(&mut state, &mut rounds),
        TryVoteOutcome::MissingTxBatch(first)
    );
    state.local_tx_sizes.insert(first, MAX_BLOCK_TX_BYTES + 1);
    assert_eq!(
        vote(&mut state, &mut rounds),
        TryVoteOutcome::BatchInUncommittedAncestor(BATCH)
    );
}

#[test]
fn state_batch_hit_blocks_vote_without_an_ancestor_match() {
    let mut state = chain();
    let mut rounds = round_state();
    state.excluded_batches.insert(BATCH);
    let result = vote(&mut state, &mut rounds);
    assert_eq!(
        (rounds.last_voted_round, rounds.min_vote_time),
        UNVOTED,
        "{result:?}"
    );
}

#[test]
fn state_lookup_checks_all_bytes_and_preserves_batch_order() {
    let mut state = chain();
    let mut rounds = round_state();
    for bit in 0..256 {
        let mut near = BATCH;
        near[bit / 8] ^= 1 << (bit % 8);
        state.excluded_batches.insert(near);
    }
    assert!(matches!(
        vote(&mut state.clone(), &mut rounds.clone()),
        TryVoteOutcome::VoteEmitted { .. }
    ));

    let first = [8; 32];
    state
        .pending_blocks
        .get_mut(&[4; 32])
        .unwrap()
        .tx_hashes
        .insert(0, first);
    state.excluded_batches.insert(BATCH);
    state.local_tx_sizes.insert(first, u64::MAX);
    assert_eq!(
        vote(&mut state, &mut rounds),
        TryVoteOutcome::BatchExcludedByState(BATCH)
    );
    state
        .pending_blocks
        .get_mut(&[3; 32])
        .unwrap()
        .tx_hashes
        .push(BATCH);
    assert_eq!(
        vote(&mut state, &mut rounds),
        TryVoteOutcome::BatchInUncommittedAncestor(BATCH)
    );
    state.excluded_batches.insert(first);
    assert_eq!(
        vote(&mut state, &mut rounds),
        TryVoteOutcome::BatchExcludedByState(first)
    );
}

#[test]
fn timestamps_must_increase_on_every_uncommitted_edge() {
    for (child, parent_time) in [(3, 3), (3, 4), (2, 2), (2, 3)] {
        let mut state = chain();
        let mut rounds = round_state();
        state
            .pending_blocks
            .get_mut(&[child - 1; 32])
            .unwrap()
            .timestamp_nanos = parent_time;
        assert_eq!(
            vote(&mut state, &mut rounds),
            TryVoteOutcome::NonIncreasingTimestamp
        );
        assert_eq!((rounds.last_voted_round, rounds.min_vote_time), UNVOTED);
    }
}

#[test]
fn committed_header_is_compared_but_its_parent_is_ignored() {
    let mut state = chain();
    let mut rounds = round_state();
    state.pending_blocks.get_mut(&[1; 32]).unwrap().parent_hash = [99; 32];
    assert!(matches!(
        vote(&mut state, &mut rounds),
        TryVoteOutcome::VoteEmitted { .. }
    ));

    let mut genesis = chain();
    let mut genesis_rounds = round_state();
    genesis.committed_round = 0;
    genesis
        .pending_blocks
        .get_mut(&[1; 32])
        .unwrap()
        .timestamp_nanos = 0;
    assert_eq!(
        vote(&mut genesis, &mut genesis_rounds),
        TryVoteOutcome::NonIncreasingTimestamp
    );
}

#[test]
fn every_uncommitted_batch_must_be_local_but_only_candidate_bytes_count() {
    let absent = [11; 32];
    for n in [2, 3] {
        let mut state = chain();
        let mut rounds = round_state();
        state
            .pending_blocks
            .get_mut(&[n; 32])
            .unwrap()
            .tx_hashes
            .push(absent);
        assert_eq!(
            vote(&mut state, &mut rounds),
            TryVoteOutcome::MissingTxBatch(absent)
        );
        assert_eq!((rounds.last_voted_round, rounds.min_vote_time), UNVOTED);
        state.local_tx_sizes.insert(absent, MAX_BLOCK_TX_BYTES);
        assert!(matches!(
            vote(&mut state, &mut rounds),
            TryVoteOutcome::VoteEmitted { .. }
        ));
    }
    let mut state = chain();
    let mut rounds = round_state();
    state
        .pending_blocks
        .get_mut(&[1; 32])
        .unwrap()
        .tx_hashes
        .push(absent);
    assert!(matches!(
        vote(&mut state, &mut rounds),
        TryVoteOutcome::VoteEmitted { .. }
    ));
}

#[test]
fn availability_precedes_time_on_the_same_header_only() {
    let mut state = chain();
    let mut rounds = round_state();
    let parent = state.pending_blocks.get_mut(&[3; 32]).unwrap();
    parent.tx_hashes = vec![[12; 32], [11; 32]];
    parent.timestamp_nanos = 4;
    assert_eq!(
        vote(&mut state, &mut rounds),
        TryVoteOutcome::NonIncreasingTimestamp
    );
    state
        .pending_blocks
        .get_mut(&[3; 32])
        .unwrap()
        .timestamp_nanos = 2;
    assert_eq!(
        vote(&mut state, &mut rounds),
        TryVoteOutcome::MissingTxBatch([12; 32])
    );
    state.local_tx_sizes.insert([12; 32], 0);
    assert_eq!(
        vote(&mut state, &mut rounds),
        TryVoteOutcome::MissingTxBatch([11; 32])
    );
    state.local_tx_sizes.insert([11; 32], 1);
    assert_eq!(
        vote(&mut state, &mut rounds),
        TryVoteOutcome::NonIncreasingTimestamp
    );
}

#[test]
fn fallback_supplies_ancestor_and_current_batch() {
    let mut state = chain();
    let mut rounds = round_state();
    state.local_tx_sizes.clear();
    state.fallback_tx_sizes.insert(BATCH, MAX_BLOCK_TX_BYTES);
    let ancestor = [3; 32];
    state
        .pending_blocks
        .get_mut(&ancestor)
        .unwrap()
        .tx_hashes
        .push(ancestor);
    assert_eq!(
        vote(&mut state, &mut rounds),
        TryVoteOutcome::MissingTxBatch(ancestor)
    );
    state.fallback_tx_sizes.insert(ancestor, u64::MAX);
    let outcome = vote(&mut state, &mut rounds);
    assert_eq!(rounds.last_voted_round, 4, "{outcome:?}");
}

#[test]
fn primary_shadows_fallback_even_for_zero_and_over_budget_sizes() {
    for primary in [None, Some(0), Some(MAX_BLOCK_TX_BYTES), Some(u64::MAX)] {
        for fallback in [None, Some(0), Some(MAX_BLOCK_TX_BYTES + 1), Some(u64::MAX)] {
            let mut state = chain();
            let mut rounds = round_state();
            state.local_tx_sizes.clear();
            if let Some(size) = primary {
                state.local_tx_sizes.insert(BATCH, size);
            }
            if let Some(size) = fallback {
                state.fallback_tx_sizes.insert(BATCH, size);
            }
            let result = vote(&mut state, &mut rounds);
            match primary.or(fallback) {
                None => assert_eq!(result, TryVoteOutcome::MissingTxBatch(BATCH)),
                Some(total_bytes) if total_bytes > MAX_BLOCK_TX_BYTES => {
                    assert_eq!(result, TryVoteOutcome::BlockPayloadTooLarge { total_bytes });
                }
                Some(_) => {
                    assert_eq!(rounds.last_voted_round, 4, "{result:?}");
                    continue;
                }
            }
            assert_eq!((rounds.last_voted_round, rounds.min_vote_time), UNVOTED);
        }
    }
}

#[test]
fn physical_batch_lookup_drives_both_vote_passes() {
    use node115_consensus::voting::batch_lookup::{BatchMap, BatchStore, BatchValue, PrimaryValue};
    use std::collections::VecDeque;

    fn map<T: Default>(tree: bool, rows: Vec<([u8; 32], T)>) -> BatchMap<T> {
        if tree {
            return BatchMap::Tree(rows.into_iter().collect());
        }
        // Leave the head at the last physical slot.
        let mut ring = VecDeque::with_capacity(rows.len());
        ring.resize_with(rows.len() - 1, Default::default);
        let mut it = rows.into_iter();
        ring.push_back(it.next().unwrap());
        while ring.len() > 1 {
            ring.pop_front();
        }
        ring.extend(it);
        assert!(!ring.as_slices().1.is_empty());
        BatchMap::Ring(ring)
    }

    let value = |backing| BatchValue {
        backing,
        ..Default::default()
    };
    for primary_tree in [false, true] {
        for fallback_tree in [false, true] {
            let store = BatchStore {
                prefix: [0; 57],
                primary: map(
                    primary_tree,
                    (0..60u8)
                        .step_by(2)
                        .map(|i| {
                            (
                                [i; 32],
                                PrimaryValue {
                                    prefix: [999; 2],
                                    batch: value(u64::from(i)),
                                },
                            )
                        })
                        .collect(),
                ),
                fallback: map(
                    fallback_tree,
                    (20..80u8)
                        .map(|i| ([i; 32], value(100 + u64::from(i))))
                        .collect(),
                ),
            };
            for i in 0..=80u8 {
                let mut state = chain();
                let mut rounds = round_state();
                state.pending_blocks.get_mut(&[4; 32]).unwrap().tx_hashes = vec![[i; 32]];
                state.pending_blocks.get_mut(&[2; 32]).unwrap().tx_hashes = vec![[79; 32]];
                let mut reads = vec![];
                let result = state.try_vote_from_store(
                    &mut rounds,
                    &BTreeSet::from([[1; 20]]),
                    &Leader,
                    &store,
                    |id| {
                        reads.push(id);
                        if id >= 100 { MAX_BLOCK_TX_BYTES + 1 } else { 1 }
                    },
                );
                if i < 60 && i % 2 == 0 {
                    assert_eq!(reads, [u64::from(i)]);
                    assert_eq!(rounds.last_voted_round, 4);
                } else if i == 79 {
                    assert_eq!(result, TryVoteOutcome::BatchInUncommittedAncestor([i; 32]));
                    assert!(reads.is_empty());
                } else if (20..80).contains(&i) {
                    assert_eq!(reads, [100 + u64::from(i)]);
                    assert_eq!(
                        result,
                        TryVoteOutcome::BlockPayloadTooLarge {
                            total_bytes: MAX_BLOCK_TX_BYTES + 1,
                        }
                    );
                } else {
                    assert_eq!(result, TryVoteOutcome::MissingTxBatch([i; 32]));
                    assert!(reads.is_empty());
                }
            }
        }
    }
}

#[test]
fn request_uses_current_cursor_payload_and_preserves_existing_actions() {
    use node115_consensus::voting::{
        batch_lookup::{BatchMap, BatchStore, BatchValue},
        request::{RequestAction, VoteRequests},
    };
    for depth in 1..=4 {
        for accepted in [false, true] {
            let mut state = chain();
            let mut rounds = round_state();
            let missing = [0xaf; 32];
            state
                .pending_blocks
                .get_mut(&[depth; 32])
                .unwrap()
                .tx_hashes
                .extend([missing, [0xbf; 32]]);
            let store = BatchStore {
                prefix: [0; 57],
                primary: BatchMap::Ring(Default::default()),
                fallback: BatchMap::Tree([(BATCH, BatchValue::default())].into()),
            };
            let old = RequestAction {
                tag: 0,
                hash: [0; 32],
                word: 10,
            };
            let mut actions = vec![old];
            let mut calls = Vec::new();
            let result = state.try_vote_with_requests(
                &mut rounds,
                &BTreeSet::from([[1; 20]]),
                &Leader,
                &store,
                |_| {
                    assert_eq!(depth, 1);
                    1
                },
                VoteRequests {
                    actions: &mut actions,
                    decide: |key, reason| {
                        calls.push((key, reason));
                        accepted.then_some(u64::MAX)
                    },
                },
            );
            assert_eq!(actions[0], old);
            if depth == 1 {
                assert!(calls.is_empty());
                assert_eq!(rounds.last_voted_round, 4);
            } else {
                assert_eq!(calls, [([depth; 32], 3)]);
                assert_eq!(result, TryVoteOutcome::MissingTxBatch(missing));
                assert_eq!((rounds.last_voted_round, rounds.min_vote_time), UNVOTED);
            }
            if accepted && depth != 1 {
                assert_eq!(
                    actions[1..],
                    [RequestAction {
                        tag: (1 << 63) + 7,
                        hash: [depth; 32],
                        word: u64::MAX
                    }]
                );
            } else {
                assert_eq!(actions.len(), 1);
            }
        }
    }
}

#[test]
fn proposal_and_vote_share_pending_entry_but_accumulate_distinct_reasons() {
    use node115_consensus::voting::{
        ProposalStep,
        batch_lookup::{BatchMap, BatchStore},
        request::{
            VoteRequests,
            state::{RequestBook, decide},
        },
    };
    let mut state = chain();
    let mut rounds = round_state();
    let mut book = RequestBook::new();
    let mut actions = Vec::new();
    let hash = [4; 32];
    let mut requests = VoteRequests {
        actions: &mut actions,
        decide: |key, reason| decide(&mut book, key, reason, (-1, 0, 4), 88, |_| unreachable!()),
    };
    requests.submit_proposal(&ProposalStep::<()>::NotScheduled);
    requests.submit_proposal(&ProposalStep::<()>::RequestAncestor { hash, argument: 5 });
    let result = state.try_vote_with_requests(
        &mut rounds,
        &BTreeSet::from([[1; 20]]),
        &Leader,
        &BatchStore {
            prefix: [0; 57],
            primary: BatchMap::Tree(Default::default()),
            fallback: BatchMap::Tree(Default::default()),
        },
        |_| unreachable!(),
        requests,
    );
    assert_eq!(result, TryVoteOutcome::MissingTxBatch(BATCH));
    assert_eq!(book.len(), 1);
    assert_eq!(book[&hash].reasons, BTreeSet::from([3, 5]));
    assert_eq!(actions.len(), 1);
    assert_eq!(
        (actions[0].tag, actions[0].hash, actions[0].word),
        ((1 << 63) + 7, hash, 88)
    );
    assert_eq!(
        decide(&mut book, hash, 3, (2, 3, 4), 89, |_| unreachable!()),
        None
    );
    assert_eq!(book[&hash].word, 88);
    assert_eq!(book[&hash].requested_at, (-1, 0, 4));
    assert_eq!(book[&hash].reasons.len(), 2);
}

#[test]
fn completed_proposal_allows_vote_retry_at_next_year_boundary() {
    use node115_consensus::voting::{
        ProposalStep,
        batch_lookup::{BatchMap, BatchStore},
        request::{
            state::{RequestBook, complete},
            timed_requests,
        },
    };
    let mut state = chain();
    let mut rounds = round_state();
    let mut book = RequestBook::new();
    let mut actions = Vec::new();
    let hash = [4; 32];
    let end = (0xfcf6dd, 86399, 1000000007);
    timed_requests(&mut book, &mut actions, (0xfcf6dd, 86397, 0), 88)
        .submit_proposal(&ProposalStep::<()>::RequestAncestor { hash, argument: 5 });
    assert_eq!(complete(&mut book, hash, end), Some(&BTreeSet::from([5])));
    for (fraction, count) in [(6, 1), (7, 2), (8, 2)] {
        let result = state.try_vote_with_requests(
            &mut rounds,
            &BTreeSet::from([[1; 20]]),
            &Leader,
            &BatchStore {
                prefix: [0; 57],
                primary: BatchMap::Tree(Default::default()),
                fallback: BatchMap::Ring(Default::default()),
            },
            |_| unreachable!(),
            timed_requests(
                &mut book,
                &mut actions,
                (0xfd0016, 0, fraction),
                90 + u64::from(fraction),
            ),
        );
        assert_eq!(result, TryVoteOutcome::MissingTxBatch(BATCH));
        assert_eq!(actions.len(), count);
        assert_eq!(book[&hash].reasons, BTreeSet::from([3, 5]));
    }
    assert_eq!((actions[1].hash, actions[1].word), (hash, 97));
    assert_eq!(book[&hash].requested_at, (0xfd0016, 0, 7));
}

#[test]
fn parent_miss_requests_exact_nonzero_key_at_each_uncommitted_depth() {
    use node115_consensus::voting::{
        batch_lookup::{BatchMap, BatchStore, BatchValue},
        request::{RequestAction, state::RequestBook, timed_requests},
    };
    let store = BatchStore {
        prefix: [0; 57],
        primary: BatchMap::Ring(Default::default()),
        fallback: BatchMap::Tree([(BATCH, BatchValue::default())].into()),
    };
    for child in 2..=4 {
        for bit in 0..256 {
            let mut state = chain();
            let mut rounds = round_state();
            let mut key = [0; 32];
            key[bit / 8] = 1 << (bit % 8);
            state
                .pending_blocks
                .get_mut(&[child; 32])
                .unwrap()
                .parent_hash = key;
            let mut actions = Vec::new();
            let mut book = RequestBook::new();
            for word in [17, 18] {
                let result = state.try_vote_with_requests(
                    &mut rounds,
                    &BTreeSet::from([[1; 20]]),
                    &Leader,
                    &store,
                    |_| unreachable!(),
                    timed_requests(&mut book, &mut actions, (0xfd0016, 0, 0), word),
                );
                assert_eq!(
                    result,
                    if child == 4 {
                        TryVoteOutcome::MissingParentBlock(key)
                    } else {
                        TryVoteOutcome::IncompleteAncestorChain(key)
                    }
                );
                assert_eq!(
                    actions,
                    [RequestAction {
                        tag: (1 << 63) + 7,
                        hash: key,
                        word: 17
                    }]
                );
                assert_eq!(book[&key].reasons, BTreeSet::from([4]));
                assert_eq!((rounds.last_voted_round, rounds.min_vote_time), UNVOTED);
            }
        }
    }
}
