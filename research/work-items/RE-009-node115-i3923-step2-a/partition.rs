// SPDX-License-Identifier: MIT
//! Two-slice search from RE-009-i3923-abci-rebuild-mixed-split, compiled upstream.
use std::collections::VecDeque;

pub fn locate(rows: &VecDeque<(u64, [u8; 32])>, key: &u64) -> usize {
    partition(rows, |(k, _)| k < key)
}

#[inline(always)]
fn partition<T, P: FnMut(&T) -> bool>(rows: &VecDeque<T>, mut pred: P) -> usize {
    let (a, b) = rows.as_slices();
    if b.first().is_some_and(&mut pred) {
        // These are disjoint slices of one deque. The sum is at most rows.len().
        a.len().wrapping_add(b.partition_point(pred))
    } else {
        a.partition_point(pred)
    }
}
