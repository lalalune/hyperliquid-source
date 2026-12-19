pub fn discard(branch: alloy_trie::BranchNodeCompact) {
    drop(branch);
}

pub fn sizes() -> [usize; 3] {
    use std::mem::size_of;
    [
        size_of::<alloy_primitives::map::B256Set>(),
        size_of::<alloy_trie::proof::ProofRetainer>(),
        size_of::<alloy_trie::HashBuilder>(),
    ]
}
