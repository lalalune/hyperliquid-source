#![no_std]
extern crate alloc;
use alloc::collections::btree_map;
#[allow(unused_attributes)] // lib.rs is included as a module in this probe.
#[path = "../../../src/node115-fee-map-iteration/src/lib.rs"]
mod fees;
pub use fees::*;

// Force a separately callable tree step, as in the schedule scan.
type Tree<'a> = btree_map::Iter<'a, [u8; 20], f64>;
pub static TREE_STEP: fn(&mut Tree<'static>) -> Option<(&'static [u8; 20], &'static f64)> =
    Iterator::next;
