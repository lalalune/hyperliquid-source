//! Scratch allocation policy of node #115 history-member long sort, 0x36fe7d0.
//! This decodes resource requirements; it does not implement the drift sorter.

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MemberScratch {
    Stack { slots: usize },
    Heap { slots: usize, bytes: usize },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MemberSortPlan {
    pub scratch: MemberScratch,
    /// Boolean forwarded to the drift helper, true for input lengths below 65.
    pub eager: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MemberCapacityOverflow;

/// Policy for the x86-64 helper, also defined for lengths outside the caller's
/// `length >= 21` branch so its arithmetic can be checked without allocating memory.
/// Error represents its allocation-layout failure branch, not native panic ABI.
/// For a real slice, its own representable byte length is an additional premise.
pub fn member_sort_plan(length: usize) -> Result<MemberSortPlan, MemberCapacityOverflow> {
    let slots = length.min(400_000).max(length - length / 2);
    let scratch = if slots < 205 {
        MemberScratch::Stack { slots: 204 }
    } else {
        let bytes = slots
            .checked_mul(20)
            .filter(|bytes| *bytes <= isize::MAX as usize)
            .ok_or(MemberCapacityOverflow)?;
        MemberScratch::Heap { slots, bytes }
    };
    Ok(MemberSortPlan {
        scratch,
        eager: length < 65,
    })
}
