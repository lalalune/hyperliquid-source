use node115_consensus::commit::{CertifiedBlockNode, TwoChainCommitOutcome, TwoChainCommitStore};

fn block(hash: u8, parent: u8, parent_cert_round: u64) -> CertifiedBlockNode {
    CertifiedBlockNode {
        block_hash: [hash; 32],
        parent_hash: [parent; 32],
        parent_cert_round,
    }
}

#[test]
fn parent_at_child_round_does_not_commit() {
    // B (round 13) certifies P (round 12), whose parent A is also round
    // 12 and points at the zero hash. Without a monotonicity guard the
    // walk reaches the committed boundary (11) and commits [A, P], two
    // blocks at the new committed round 12.
    let mut store = TwoChainCommitStore::new(11, 0);
    store.zero_hash_round = 11;
    store.register_block(block(0xaa, 0x00, 11));
    store.register_block(block(0xbb, 0xaa, 11));
    store.register_block(block(0xcc, 0xbb, 12));
    assert_eq!(
        store.try_two_chain_commit(&[0xcc; 32]),
        TwoChainCommitOutcome::NoCommit
    );
    assert_eq!(store.committed_round, 11);

    // A strictly decreasing ancestor chain still commits.
    let mut store = TwoChainCommitStore::new(11, 0);
    store.zero_hash_round = 11;
    store.register_block(block(0xaa, 0x00, 11));
    store.register_block(block(0xbb, 0xaa, 12));
    store.register_block(block(0xcc, 0xbb, 13));
    assert!(matches!(
        store.try_two_chain_commit(&[0xcc; 32]),
        TwoChainCommitOutcome::Committed { new_committed_round: 13, .. }
    ));
}
