use node115_consensus::{
    commit::TwoChainCommitOutcome,
    voting::{
        HotStuffVoteState, PendingBlockHeader,
        batch_lookup::{BatchMap, BatchStore, BatchValue, PrimaryValue},
        request::{RequestAction, state::RequestBook, timed_requests},
    },
};

fn fixture() -> (HotStuffVoteState, BatchStore) {
    let mut state = HotStuffVoteState {
        committed_round: 1,
        ..Default::default()
    };
    for i in 1u8..=6 {
        state.pending_blocks.insert(
            [i; 32],
            PendingBlockHeader {
                block_hash: [i; 32],
                parent_hash: [i - 1; 32],
                parent_round: u64::from(i - 1),
                block_round: i.into(),
                validator_set_round: 0,
                timestamp_nanos: 0,
                tx_hashes: vec![[10; 32], [11; 32]],
            },
        );
    }
    let batches = BatchStore {
        prefix: [0; 57],
        primary: BatchMap::Ring([([10; 32], PrimaryValue::default())].into()),
        fallback: BatchMap::Tree([([11; 32], BatchValue::default())].into()),
    };
    (state, batches)
}

#[test]
fn first_unavailable_block_stops_the_walk() {
    for depth in 2..=5 {
        for bit in 0..256 {
            let (mut state, batches) = fixture();
            let mut missing = [11; 32];
            missing[bit / 8] ^= 1 << (bit % 8);
            let owner = [depth; 32];
            state
                .pending_blocks
                .get_mut(&owner)
                .unwrap()
                .tx_hashes
                .push(missing);
            state.pending_blocks.remove(&[depth - 1; 32]);
            let mut book = RequestBook::new();
            let mut actions = vec![];
            for _ in 0..2 {
                let requests = timed_requests(&mut book, &mut actions, (0xfd0016, 0, 0), 71);
                assert_eq!(
                    state.commit_pending(&[6; 32], &batches, requests),
                    TwoChainCommitOutcome::NoCommit
                );
                assert_eq!(state.committed_round, 1);
            }
            assert_eq!(
                actions,
                [RequestAction {
                    tag: 0x8000000000000007,
                    hash: owner,
                    word: 71
                }]
            );
            assert_eq!(book[&owner].reasons, [1].into());
        }
    }
}

#[test]
fn retry_ignores_certified_and_boundary_payloads() {
    let (mut state, mut batches) = fixture();
    for i in [1, 6] {
        state
            .pending_blocks
            .get_mut(&[i; 32])
            .unwrap()
            .tx_hashes
            .push([99; 32]);
    }
    state
        .pending_blocks
        .get_mut(&[4; 32])
        .unwrap()
        .tx_hashes
        .clear();
    state
        .pending_blocks
        .get_mut(&[3; 32])
        .unwrap()
        .tx_hashes
        .insert(0, [12; 32]);
    let mut book = RequestBook::new();
    let mut actions = vec![];
    let requests = timed_requests(&mut book, &mut actions, (0xfd0016, 0, 0), 71);
    assert_eq!(
        state.commit_pending(&[6; 32], &batches, requests),
        TwoChainCommitOutcome::NoCommit
    );
    assert_eq!(state.committed_round, 1);
    assert_eq!(book[&[3; 32]].reasons, [1].into());
    let BatchMap::Tree(tree) = &mut batches.fallback else {
        unreachable!()
    };
    tree.insert([12; 32], BatchValue::default());
    let requests = timed_requests(&mut book, &mut actions, (0xfd0016, 0, 0), 71);
    let TwoChainCommitOutcome::Committed {
        committed_blocks, ..
    } = state.commit_pending(&[6; 32], &batches, requests)
    else {
        panic!()
    };
    assert_eq!(state.committed_round, 5);
    assert_eq!(
        committed_blocks
            .iter()
            .map(|b| b.block_hash[0])
            .collect::<Vec<_>>(),
        [2, 3, 4, 5]
    );
    assert_eq!(actions.len(), 1);
}
