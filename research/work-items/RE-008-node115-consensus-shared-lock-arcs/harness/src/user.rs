//! Users of the shared values in a unit of their own: the node drops them from other units.
use crate::shared::{Lock, Recent, Tracked};
use std::hint::black_box;
use std::sync::Arc;

#[inline(never)]
pub fn release(tracked: Arc<Lock<Tracked>>, recent: Recent) {
    black_box(&tracked);
    drop(tracked);
    drop(recent);
}

/// Weight: keeps the unit of these users apart from the glue.
#[inline(never)]
pub fn weight(x: u64) {
    crate::filler::ten!(crate::filler::ten!(crate::filler::ten!(black_box(x))));
    crate::filler::ten!(crate::filler::ten!(crate::filler::ten!(black_box(x))));
    crate::filler::ten!(crate::filler::ten!(crate::filler::ten!(black_box(x))));
    crate::filler::ten!(crate::filler::ten!(crate::filler::ten!(black_box(x))));
}
