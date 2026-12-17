#![forbid(unsafe_code)]
//! Ordered-map iterator step, kept out of line as in the target (`0x5136930`).

use std::collections::btree_map::Iter;

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Flag {
    Unset,
    On,
    Off,
}

#[inline(never)]
fn step<'a>(flags: &mut Iter<'a, usize, Flag>) -> Option<(&'a usize, &'a Flag)> {
    flags.next()
}

/// Callers inline this at link time, which leaves a direct call to the step.
pub fn next_flag<'a>(flags: &mut Iter<'a, usize, Flag>) -> Option<(&'a usize, &'a Flag)> {
    step(flags)
}
