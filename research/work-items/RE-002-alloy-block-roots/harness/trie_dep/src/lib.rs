use alloy_trie::BranchNodeCompact;
pub fn drop_branch(b: BranchNodeCompact) -> u16 {
    let m = b.state_mask.get();
    drop(b);
    m
}
