//! Clean-room model of one node #115 function, `change::change`. Names are inferred. Compiled, never run. MIT.
#![allow(dead_code)]
mod change;
mod l1_map;
mod row;

/// Keeps every function of the probe alive; not a claim about the node.
#[inline(never)]
pub fn keep() -> usize {
    change::change as usize ^ change::change_2 as usize ^ row::problems as usize
}
