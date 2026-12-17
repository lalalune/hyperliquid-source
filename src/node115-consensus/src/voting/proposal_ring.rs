//! Proposal collection at state +0x280. The caller chooses the deque
//! iterator variant at 0x2e145ed and advances by 0x78 per element.
use std::collections::{VecDeque, vec_deque::Iter};

/// Projection of a valid in-memory row. The backing word identifies
/// another object and is never dereferenced by this reconstruction.
#[repr(C)]
#[derive(Clone, Debug)]
pub struct ProposalRecord {
    pub hash: [u8; 32],
    pub date: i32,
    pub seconds: u32,
    pub nanos: u32,
    pub opaque: [u8; 60],
    pub backing: u64,
    pub auxiliary: u64,
}

const _: () = {
    assert!(size_of::<ProposalRecord>() == 0x78);
    assert!(std::mem::offset_of!(ProposalRecord, date) == 0x20);
    assert!(std::mem::offset_of!(ProposalRecord, backing) == 0x68);
    assert!(std::mem::offset_of!(ProposalRecord, auxiliary) == 0x70);
};

/// Both runs are visited in logical order, including equal timestamp ties.
pub fn proposal_iter(rows: &VecDeque<ProposalRecord>) -> Iter<'_, ProposalRecord> {
    rows.iter()
}
