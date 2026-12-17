//! Proposal candidate order at 0x2e152b5. The three fields are compared
//! lexicographically with signedness from 0x26d3d32..0x26d3d69.
#[repr(C)]
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct ProposalOrderKey(pub i32, pub u32, pub u32);

/// Logical fields stored by 0x2e1466d. The word at +8 moves with the
/// record but neither affects the comparison nor contributes to size.
#[repr(C)]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ProposalBatch {
    pub size: u64,
    pub auxiliary: u64,
    pub hash: [u8; 32],
    pub key: ProposalOrderKey,
}

/// Preserve input order on ties, including when sizes differ.
pub fn order_proposal_batches(rows: &mut [ProposalBatch]) {
    rows.sort_by_key(|row| row.key);
}
