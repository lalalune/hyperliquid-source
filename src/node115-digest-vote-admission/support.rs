//! Physical update after admission, for a key already present in a support map.
//! Treat the entire copied slot as opaque, including any padding.
use crate::Voter;

pub type SupportSlot = [u8; 72];

impl Voter {
    fn key(&self) -> &[u8] {
        match self {
            Self::Key20(k) => k,
            Self::Key32(k) => k,
        }
    }
}

fn exchange(bytes: &mut [u8], offset: usize, incoming: SupportSlot) -> Option<SupportSlot> {
    let slot = bytes.get_mut(offset..)?.first_chunk_mut::<72>()?;
    Some(std::mem::replace(slot, incoming))
}

/// Replace a flat lookup hit at logical rank, returning the displaced bytes.
/// Pass the full physical allocation, including unused rows. The caller supplies
/// the selected family's ring after any demotion. A stale hit, wrong key or
/// inconsistent geometry returns None without writing. Native bounds failures
/// can instead enter diagnostics. This does not perform vacant insertion.
pub fn replace_flat_hit(
    allocation: &mut [u8],
    head: usize,
    len: usize,
    rank: usize,
    voter: Voter,
    incoming: SupportSlot,
) -> Option<SupportSlot> {
    let value = match voter {
        Voter::Key20(_) => 24,
        Voter::Key32(_) => 32,
    };
    let stride = value + incoming.len();
    let capacity = allocation.len() / stride;
    if !allocation.len().is_multiple_of(stride) || head >= capacity || len > capacity || rank >= len
    {
        return None;
    }
    // Valid ranks cross the physical end at most once.
    let index = head + rank;
    let physical = if index >= capacity {
        index - capacity
    } else {
        index
    };
    let row = &mut allocation[physical * stride..][..stride];
    if !row.starts_with(voter.key()) {
        return None;
    }
    exchange(row, value, incoming)
}
