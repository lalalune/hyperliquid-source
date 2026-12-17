#![forbid(unsafe_code)]
//! Ordered-set iterator step, kept out of line as in the target (`0x37c4aa0`).

use std::collections::btree_set::Iter;

#[inline(never)]
fn step<'a>(tokens: &mut Iter<'a, usize>) -> Option<&'a usize> {
    tokens.next()
}

/// Callers inline this at link time, which leaves a direct call to the step.
pub fn next_token<'a>(tokens: &mut Iter<'a, usize>) -> Option<&'a usize> {
    step(tokens)
}
