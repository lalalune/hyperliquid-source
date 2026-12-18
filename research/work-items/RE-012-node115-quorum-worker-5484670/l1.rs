// MIT. Layout from src/node115-abci/src/abci_hash.rs, ReductionNode and ReductionRow.
pub struct L1Hash(pub [u8; 32]);

#[repr(u8)]
pub enum ReductionNode {
    Leaf([u8; 32]) = 0,
    Nested(Vec<ReductionRow>) = 1,
}

#[repr(C)]
pub struct ReductionRow {
    pub index: u64,
    pub value: ReductionNode,
}

const _: () = {
    assert!(size_of::<ReductionNode>() == 40);
    assert!(size_of::<ReductionRow>() == 48);
    assert!(std::mem::offset_of!(ReductionRow, value) == 8);
};

// Addressable call boundary only.
#[inline(never)]
pub fn digest(n: &ReductionNode) -> [u8; 32] {
    assert!(std::hint::black_box(true));
    std::hint::black_box(n);
    std::hint::black_box([0; 32])
}
