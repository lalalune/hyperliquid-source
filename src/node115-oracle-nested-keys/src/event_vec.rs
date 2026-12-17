//! Projected event storage at #115 0x59630a0 and 0x5962310.
//! The allocator callback sees the target byte layout. The host Vec
//! stores only the known fields, without inventing inactive payload bytes.
use crate::dispatch::{Event, Venue};
use std::alloc::Layout;

#[derive(Debug, PartialEq, Eq)]
pub enum GrowthError {
    Capacity,
    Allocation(Layout),
}

impl Venue {
    /// Layout requested when length equals capacity. The target's old
    /// allocation must itself be a valid layout for this venue.
    pub fn event_growth(self, capacity: usize) -> Result<(usize, Layout), GrowthError> {
        let stride = match self {
            Venue::Spot => 712,
            Venue::Perpetual { .. } => 696,
        };
        let count = capacity.checked_mul(2).ok_or(GrowthError::Capacity)?.max(4);
        let bytes = count.checked_mul(stride).ok_or(GrowthError::Capacity)?;
        let layout = Layout::from_size_align(bytes, 8).map_err(|_| GrowthError::Capacity)?;
        Ok((count, layout))
    }

    /// Append hook for dispatch_events. Rejecting a request stops dispatch
    /// after the builder call and leaves the vector and its prefix intact.
    /// The callback receives the old slot count and requested byte layout.
    pub fn append_event<S>(
        self,
        events: &mut Vec<Event<S>>,
        event: Event<S>,
        allocate: impl FnOnce(usize, Layout) -> bool,
    ) -> Result<(), GrowthError> {
        if events.len() == events.capacity() {
            let old = events.capacity();
            let (new, layout) = self.event_growth(old)?;
            if !allocate(old, layout) {
                return Err(GrowthError::Allocation(layout));
            }
            events
                .try_reserve_exact(new - old)
                .map_err(|_| GrowthError::Allocation(layout))?;
        }
        events.push(event);
        Ok(())
    }
}
