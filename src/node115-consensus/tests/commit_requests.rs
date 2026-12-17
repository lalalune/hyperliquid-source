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
