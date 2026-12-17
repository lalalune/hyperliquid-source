//! Compile-only ABI comparison for the #115 producer at 0x5a71d90.
//! The two helper declarations describe call boundaries only. Do not link
//! this probe into the crate or invoke it against any captured object.
use projection::{Key, Trackers};
use std::collections::{btree_set, BTreeSet};
use std::mem::MaybeUninit;

#[repr(C)]
pub struct Owner {
    opaque: [MaybeUninit<u64>; 41],
    trackers: Trackers,
}

type Input<'a> = (btree_set::Iter<'a, Key>, &'a Trackers);
type Rows = [MaybeUninit<u64>; 4];
// Model the available reused stack space. The return type is unresolved.
type Scratch = [MaybeUninit<u64>; 10];

extern "Rust" {
    fn build_rows(input: Input<'_>) -> Rows;
    fn consume(owner: &mut Owner, rows: Rows) -> Scratch;
}

/// # Safety
/// Requires compatible definitions of both external helpers. None are linked.
pub unsafe fn project_keys(owner: &mut Owner, keys: &BTreeSet<Key>) {
    let rows = unsafe { build_rows((keys.iter(), &owner.trackers)) };
    let _ = unsafe { consume(owner, rows) };
}
