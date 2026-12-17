//! `l1/src/book/level.rs`: one price level.
use crate::priority_map::PriorityMap;
use std::collections::VecDeque;

#[repr(C)]
pub struct Level {
    pub head: Option<usize>,
    pub tail: Option<usize>,
    /// First order without a priority.
    pub first_normal: Option<usize>,
    pub ring: VecDeque<hl_re006_ob_ext::RingEntry>,
    pub priorities: PriorityMap,
    _p: u64,
    pub total_sz: u64,
    pub count: usize,
}
const _: [(); 0x80] = [(); std::mem::size_of::<Level>()];

/// Queue-end test behind a trait that is resolved only at instantiation, so
/// LLVM rather than the MIR inliner inlines it. That fixes the block order of
/// the two end tests; it is a modelling device, not recovered source.
pub trait QueueEnd {
    fn vacant(end: &Option<usize>) -> bool {
        end.is_none()
    }
}
impl QueueEnd for hl_re006_ob_ext::BookEvent2b8 {}
impl QueueEnd for hl_re006_ob_ext::BookEvent2c8 {}

/// Two steps of `Slab::link` behind a trait for the same reason as
/// [`QueueEnd`]: a modelling device that fixes when they are inlined.
pub trait LinkStep {
    fn grow(total: &mut u64, sz: u64) {
        crate::qty::add_alert(total, sz)
    }
    fn at(key: usize) -> Option<usize> {
        Some(key)
    }
}
impl LinkStep for hl_re006_ob_ext::BookEvent2b8 {}
impl LinkStep for hl_re006_ob_ext::BookEvent2c8 {}
