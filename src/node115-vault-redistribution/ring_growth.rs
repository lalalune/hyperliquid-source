//! Successful growth geometry for the #115 temporary 32-byte vault rows.
//! The caller supplies a grown allocation preserving the old physical prefix.
//! This module does not implement the native allocator or its failure reporter.

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GrowthStop {
    InvalidLayout,
    CapacityOverflow,
    WrongAllocationLength,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GrowthPlan {
    pub capacity: usize,
    pub head: usize,
    pub source: usize,
    pub destination: usize,
    pub count: usize,
}

/// Plan the successful return of 0x455e070 through 0x43bbe20.
/// Valid allocations of 32-byte, alignment-eight rows cannot exceed this bound.
/// Invalid layouts and overflow are errors here, rather than native panics.
pub fn growth_plan(capacity: usize, head: usize, len: usize) -> Result<GrowthPlan, GrowthStop> {
    const MAX_ROWS: usize = ((isize::MAX as usize) - 7) / 32;
    if len > capacity || (capacity == 0 && head != 0) || (capacity != 0 && head >= capacity) {
        return Err(GrowthStop::InvalidLayout);
    }
    if capacity > MAX_ROWS {
        return Err(GrowthStop::CapacityOverflow);
    }
    let grown = capacity
        .checked_mul(2)
        .ok_or(GrowthStop::CapacityOverflow)?
        .max(4);
    if grown > MAX_ROWS {
        return Err(GrowthStop::CapacityOverflow);
    }
    let mut plan = GrowthPlan {
        capacity: grown,
        head,
        source: 0,
        destination: 0,
        count: 0,
    };
    if head <= capacity - len {
        return Ok(plan);
    }
    let high = capacity - head;
    let low = len - high;
    if high <= low || grown - capacity < low {
        plan.head = grown - high;
        plan.source = head;
        plan.destination = plan.head;
        plan.count = high;
    } else {
        plan.source = 0;
        plan.destination = capacity;
        plan.count = low;
    }
    Ok(plan)
}

/// Relocate the old live rows after successful allocation. `slots` must have
/// the planned new length, and its old-capacity prefix must be preserved.
/// All row bytes are opaque; neither padding nor spare slots are initialized
/// here. Errors leave the supplied storage and head unchanged.
pub fn relocate_after_growth(
    slots: &mut [[u8; 32]],
    old_capacity: usize,
    head: &mut usize,
    len: usize,
) -> Result<GrowthPlan, GrowthStop> {
    let plan = growth_plan(old_capacity, *head, len)?;
    if slots.len() != plan.capacity {
        return Err(GrowthStop::WrongAllocationLength);
    }
    slots.copy_within(plan.source..plan.source + plan.count, plan.destination);
    *head = plan.head;
    Ok(plan)
}
