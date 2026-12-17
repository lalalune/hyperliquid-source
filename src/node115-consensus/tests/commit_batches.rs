use node115_consensus::{
    commit::TwoChainCommitOutcome,
    round_progression::PACKED_UNIX_EPOCH,
    voting::{
        HotStuffVoteState, PendingBlockHeader, QcSummary, StoredQc,
        batch_lookup::{BatchMap, BatchStore, BatchValue, PrimaryValue},
        request::{RequestAction, state::RequestBook, timed_requests},
    },
};

fn fixture() -> (HotStuffVoteState, BatchStore) {
    let mut state = HotStuffVoteState {
        committed_round: 1,
        highest_qc: Some(StoredQc::Summary(QcSummary {
            round: 6,
            block_hash: [6; 32],
        })),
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
                time: PACKED_UNIX_EPOCH,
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
                    state.commit_pending(&batches, requests),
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
        state.commit_pending(&batches, requests),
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
    } = state.commit_pending(&batches, requests)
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

struct Leader;
impl node115_consensus::ProposerProvider for Leader {
    fn proposer_for_round(&self, _: u64) -> Option<[u8; 20]> {
        Some([1; 20])
    }
}

#[test]
fn commit_reads_retained_certificate_after_conflict() {
    use node115_consensus::{Certificate, RoundState, nested_certificate::sigmap::SigMap};
    for bit in 0..256 {
        let (mut state, batches) = fixture();
        state.highest_qc = None;
        let mut rounds = RoundState::<Certificate>::new([1; 20], 10);
        let qc = |round, hash| Certificate {
            sigs: SigMap::tree([]),
            pair: [0; 2],
            f30: round,
            f38: 0,
            f40: 0,
            hash,
        };
        let mut retained = [6; 32];
        retained[bit / 8] ^= 1 << (bit % 8);
        state.process_certificate(&mut rounds, &Leader, qc(6, retained));
        let out = state.process_certificate(&mut rounds, &Leader, qc(6, [6; 32]));
        assert!(out.equivocation_alert.is_some());
        state.process_certificate(&mut rounds, &Leader, qc(5, [5; 32]));
        let mut book = RequestBook::new();
        let mut actions = vec![];
        let requests = timed_requests(&mut book, &mut actions, (0xfd0016, 0, 0), 22);
        assert_eq!(
            state.commit_pending(&batches, requests),
            TwoChainCommitOutcome::NoCommit
        );
        assert_eq!(state.committed_round, 1);
        assert_eq!(actions[0].hash, retained);
        assert_eq!(book[&retained].reasons, [0].into());
    }
}

#[test]
fn only_higher_summary_redirects_commit() {
    let (mut state, batches) = fixture();
    let mut rounds = node115_consensus::RoundState::<u64>::new([1; 20], 10);
    let mut book = RequestBook::new();
    let mut actions = vec![];
    for initial in [
        None,
        Some(StoredQc::Summary(QcSummary {
            round: 5,
            block_hash: [0; 32],
        })),
    ] {
        state.highest_qc = initial;
        let requests = timed_requests(&mut book, &mut actions, (0xfd0016, 0, 0), 22);
        assert_eq!(
            state.commit_pending(&batches, requests),
            TwoChainCommitOutcome::NoCommit
        );
        assert!(actions.is_empty());
    }
    for round in [5, 6] {
        let report = state.process_qc(
            &mut rounds,
            &Leader,
            QcSummary {
                round,
                block_hash: [round as u8; 32],
            },
        );
        assert_eq!(report.updated_highest_qc, round == 6);
        let requests = timed_requests(&mut book, &mut actions, (0xfd0016, 0, 0), 22);
        let result = state.commit_pending(&batches, requests);
        assert_eq!(
            matches!(result, TwoChainCommitOutcome::Committed { .. }),
            round == 6
        );
        assert_eq!(state.committed_round, if round == 6 { 5 } else { 1 });
        assert!(actions.is_empty());
    }
}

fn proposal_six() -> node115_consensus::ConsensusBlock {
    use node115_consensus::{
        BlockJustification, Certificate, ConsensusBlock, nested_certificate::sigmap::SigMap,
    };

    ConsensusBlock {
        proposer: [9; 20],
        tx_hashes: vec![[10; 32], [11; 32]],
        justification: BlockJustification::Qc(Certificate {
            sigs: SigMap::empty_ring(),
            pair: [0; 2],
            f30: 5,
            f38: 4,
            f40: 0,
            hash: [5; 32],
        }),
    }
}

#[test]
fn proposal_commit_sees_the_new_row_for_a_previously_retained_qc() {
    let (mut state, batches) = fixture();
    state.pending_blocks.remove(&[6; 32]);
    let mut rounds = node115_consensus::RoundState::new([1; 20], 7);
    let mut book = RequestBook::new();
    let mut actions = vec![];
    let (receipt, commit) = state.handle_admitted_proposal(
        &mut rounds,
        &Leader,
        &proposal_six(),
        |state, block| {
            assert_eq!(state.committed_round, 1);
            let row = PendingBlockHeader::from_block(block, [6; 32], PACKED_UNIX_EPOCH);
            state.pending_blocks.insert(row.block_hash, row);
            Ok::<_, u8>(())
        },
        &batches,
        timed_requests(&mut book, &mut actions, PACKED_UNIX_EPOCH, 22),
    );
    assert!(!receipt.unwrap().updated_highest_qc);
    assert_eq!(state.signer_rounds[&[9; 20]], 6);
    let TwoChainCommitOutcome::Committed {
        new_committed_round,
        committed_blocks,
    } = commit
    else {
        panic!("the newly available certified block must extend the walk");
    };
    assert_eq!((new_committed_round, state.committed_round), (5, 5));
    assert_eq!(
        committed_blocks
            .iter()
            .map(|b| b.block_hash[0])
            .collect::<Vec<_>>(),
        [2, 3, 4, 5]
    );
    assert!(actions.is_empty());
}

#[test]
fn proposal_commit_survives_storage_failure_and_uses_the_new_parent_qc() {
    for missing in [false, true] {
        let (mut state, batches) = fixture();
        state.highest_qc = None;
        state.pending_blocks.remove(&[6; 32]);
        if missing {
            state.pending_blocks.remove(&[5; 32]);
        }
        let mut rounds = node115_consensus::RoundState::new([1; 20], 5);
        let mut book = RequestBook::new();
        let mut actions = vec![];
        let (receipt, commit) = state.handle_admitted_proposal(
            &mut rounds,
            &Leader,
            &proposal_six(),
            |state, _| {
                assert_eq!(state.highest_certificate().unwrap().hash, [5; 32]);
                assert_eq!(state.committed_round, 1);
                Err(1u8)
            },
            &batches,
            timed_requests(&mut book, &mut actions, PACKED_UNIX_EPOCH, 22),
        );
        assert_eq!(receipt.unwrap_err(), 1);
        assert_eq!(rounds.round, 6);
        assert!(state.signer_rounds.is_empty());
        if missing {
            assert_eq!(commit, TwoChainCommitOutcome::NoCommit);
            assert_eq!(state.committed_round, 1);
            assert_eq!(actions.len(), 1);
            assert_eq!(actions[0].hash, [5; 32]);
            assert_eq!(book[&[5; 32]].reasons, [0].into());
        } else {
            assert!(matches!(
                commit,
                TwoChainCommitOutcome::Committed {
                    new_committed_round: 4,
                    ..
                }
            ));
            assert_eq!(state.committed_round, 4);
            assert!(actions.is_empty());
        }
    }
}
