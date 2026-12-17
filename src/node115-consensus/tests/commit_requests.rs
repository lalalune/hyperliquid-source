use node115_consensus::{
    commit::{CertifiedBlockNode, TwoChainCommitOutcome, TwoChainCommitStore},
    voting::request::{RequestAction, state::RequestBook, timed_requests},
};

fn insert(store: &mut TwoChainCommitStore, key: [u8; 32], parent: [u8; 32], round: u64) {
    store.register_block(CertifiedBlockNode {
        block_hash: key,
        parent_hash: parent,
        parent_cert_round: round - 1,
    });
}

#[test]
fn zero_certified_key_bypasses_even_a_stored_chain() {
    let mut store = TwoChainCommitStore::default();
    insert(&mut store, [0; 32], [1; 32], 2);
    insert(&mut store, [1; 32], [0; 32], 1);
    assert_eq!(
        store.try_two_chain_commit(&[0; 32]),
        TwoChainCommitOutcome::NoCommit
    );
    assert_eq!(store.committed_round, 0);
}

#[test]
fn both_initial_misses_share_the_vote_request_book() {
    use node115_consensus::voting::request::state::{complete, decide};
    for bit in 0..256 {
        let mut key = [0; 32];
        key[bit / 8] = 1 << (bit % 8);
        let mut store = TwoChainCommitStore::default();
        let mut book = RequestBook::new();
        let mut actions = Vec::new();
        let now = (0xfd0016, 0, 0);
        insert(&mut store, [3; 32], key, 2);
        for hash in [key, [3; 32]] {
            assert_eq!(
                store.try_two_chain_commit_with_requests(
                    &hash,
                    timed_requests(&mut book, &mut actions, now, 17)
                ),
                TwoChainCommitOutcome::NoCommit
            );
            assert_eq!(store.committed_round, 0);
        }
        assert_eq!(
            actions,
            [RequestAction {
                tag: 0x8000_0000_0000_0007,
                hash: key,
                word: 17
            }]
        );
        assert_eq!(decide(&mut book, key, 4, now, 19, |_| unreachable!()), None);
        assert_eq!(
            complete(&mut book, key, now)
                .unwrap()
                .iter()
                .copied()
                .collect::<Vec<_>>(),
            [0, 4]
        );
        for (sec, count) in [(0, 1), (1, 2)] {
            store.try_two_chain_commit_with_requests(
                &[3; 32],
                timed_requests(&mut book, &mut actions, (now.0, sec, 0), 23),
            );
            assert_eq!(actions.len(), count);
        }
        assert_eq!(
            actions[1],
            RequestAction {
                word: 23,
                ..actions[0]
            }
        );
        insert(&mut store, key, [0; 32], 1);
        for hash in [[0; 32], key, [3; 32]] {
            store.try_two_chain_commit_with_requests(
                &hash,
                timed_requests(&mut book, &mut actions, now, 25),
            );
        }
        assert_eq!(store.committed_round, 1);
        assert_eq!(book.len(), 1);
        assert_eq!(actions.len(), 2);
    }
}

#[test]
fn missing_ancestor_aborts_the_entire_staged_commit() {
    for depth in 1..=4u8 {
        for bit in 0..256 {
            let mut key = [0; 32];
            key[bit / 8] = 1 << (bit % 8);
            let mut store = TwoChainCommitStore::new(10, 0);
            let mut parent = key;
            for n in 1..=depth + 1 {
                insert(&mut store, [n; 32], parent, 10 + u64::from(n));
                parent = [n; 32];
            }
            let mut book = RequestBook::new();
            let mut actions = Vec::new();
            for word in [31, 32] {
                let outcome = store.try_two_chain_commit_with_requests(
                    &parent,
                    timed_requests(&mut book, &mut actions, (0xfd0016, 0, 0), word),
                );
                assert_eq!(outcome, TwoChainCommitOutcome::NoCommit);
                assert_eq!(store.committed_round, 10);
            }
            assert_eq!(
                actions,
                [RequestAction {
                    tag: 0x8000_0000_0000_0007,
                    hash: key,
                    word: 31
                }]
            );
            assert_eq!(book[&key].reasons, [2].into());
            assert_eq!(
                store.try_two_chain_commit(&parent),
                TwoChainCommitOutcome::NoCommit
            );
            insert(&mut store, key, [0; 32], 10);
            let TwoChainCommitOutcome::Committed {
                new_committed_round,
                committed_blocks,
            } = store.try_two_chain_commit(&parent)
            else {
                panic!("complete chain rejected")
            };
            assert_eq!(new_committed_round, 10 + u64::from(depth));
            assert_eq!(
                committed_blocks
                    .iter()
                    .map(|b| b.block_hash)
                    .collect::<Vec<_>>(),
                (1..=depth).map(|n| [n; 32]).collect::<Vec<_>>()
            );
        }
    }
}

#[test]
fn boundary_requires_exact_round_even_for_zero_parent() {
    for zero in [false, true] {
        for boundary in [9, 10, 11] {
            let mut store = TwoChainCommitStore::new(10, 0);
            store.zero_hash_round = boundary;
            insert(
                &mut store,
                [1; 32],
                if zero { [0; 32] } else { [4; 32] },
                12,
            );
            insert(&mut store, [2; 32], [1; 32], 13);
            insert(&mut store, [4; 32], [0; 32], boundary);
            let mut actions = Vec::new();
            let mut book = RequestBook::new();
            store.try_two_chain_commit_with_requests(
                &[2; 32],
                timed_requests(&mut book, &mut actions, (0xfd0016, 0, 0), 1),
            );
            assert_eq!(store.committed_round, if boundary == 10 { 12 } else { 10 });
            assert!(book.is_empty() && actions.is_empty());
        }
    }
}
