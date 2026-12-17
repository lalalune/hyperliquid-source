let mut store = TwoChainCommitStore::new(state.committed_round,0);
for b in state.pending_blocks.values() {
    store.register_block(CertifiedBlockNode { block_hash:b.block_hash, parent_hash:b.parent_hash, parent_cert_round:b.parent_round });
}
store.try_two_chain_commit_with_requests(&[6;32], requests)
