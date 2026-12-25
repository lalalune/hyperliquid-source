use alloy_trie::{proof::ProofNodes, HashBuilder};
use std::hint::black_box;

#[inline(never)]
pub fn retain() {
    black_box(ProofNodes::insert as fn(_, _, _) -> _);
    black_box(<HashBuilder>::add_leaf as fn(_, _, _));
}

const _: () = {
    use alloy_trie::{BranchNodeCompact, Nibbles};
    use std::mem::size_of;
    assert!(size_of::<(Nibbles, alloy_primitives::Bytes)>() == 72);
    assert!(size_of::<(Nibbles, BranchNodeCompact)>() == 88);
};
