use std::sync::mpsc;
use std::time::Duration;

use node115_consensus::commit::{CertifiedBlockNode, TwoChainCommitOutcome, TwoChainCommitStore};

#[test]
fn commit_walk_terminates_without_commit_on_self_and_two_node_cycles() {
    // Case 1: self-parent cycle p -> p
    {
        let (tx, rx) = mpsc::channel();
        std::thread::spawn(move || {
            let mut store = TwoChainCommitStore::new(5, 0);
            store.register_block(CertifiedBlockNode {
                block_hash: [1u8; 32],
                parent_hash: [1u8; 32],
                parent_cert_round: 10,
            });
            store.register_block(CertifiedBlockNode {
                block_hash: [2u8; 32],
                parent_hash: [1u8; 32],
                parent_cert_round: 11,
            });
            let out = store.try_two_chain_commit(&[2u8; 32]);
            let _ = tx.send((out, store.committed_round));
        });
        let (out, committed) = rx
            .recv_timeout(Duration::from_millis(200))
            .expect("commit_walk hung on self-parent cycle");
        assert_eq!(out, TwoChainCommitOutcome::NoCommit);
        assert_eq!(committed, 5);
    }

    // Case 2: two-node cycle a -> p -> a
    {
        let (tx, rx) = mpsc::channel();
        std::thread::spawn(move || {
            let mut store = TwoChainCommitStore::new(5, 0);
            store.register_block(CertifiedBlockNode {
                block_hash: [0xaa; 32],
                parent_hash: [0xbb; 32],
                parent_cert_round: 8,
            });
            store.register_block(CertifiedBlockNode {
                block_hash: [0xbb; 32],
                parent_hash: [0xaa; 32],
                parent_cert_round: 10,
            });
            store.register_block(CertifiedBlockNode {
                block_hash: [0xcc; 32],
                parent_hash: [0xbb; 32],
                parent_cert_round: 11,
            });
            let out = store.try_two_chain_commit(&[0xcc; 32]);
            let _ = tx.send((out, store.committed_round));
        });
        let (out, committed) = rx
            .recv_timeout(Duration::from_millis(200))
            .expect("commit_walk hung on two-node cycle");
        assert_eq!(out, TwoChainCommitOutcome::NoCommit);
        assert_eq!(committed, 5);
    }
}
