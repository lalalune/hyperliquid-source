//! Partition A1 two-variant enum clones: Result<VecDeque<T>, BTreeMap<K, V>> and the reverse order,
//! for #115's 153-byte clone bodies (0x2949580, 0x2ced080) that branch on a VecDeque capacity niche
//! (word 0 == i64::MIN selects the BTreeMap variant at offset 8) and call VecDeque::clone (0x24f3880)
//! and clone_subtree (0x2467130, leaf 0x70: u64 keys, one-byte values).
//! Instantiated through fn pointers; no harness closure in a std generic argument.
#![forbid(unsafe_code)]
#![allow(dead_code)]
use std::collections::{BTreeMap, VecDeque};
use std::hint::black_box;

/// Layout stand-ins: plain types with derived impls only.
pub mod standin {
    #[derive(Clone, Copy)]
    pub struct K3(pub u8, pub u64);
}
use standin::K3;

#[inline(never)]
pub fn cl<T: Clone + 'static>() {
    black_box(<T as Clone>::clone as fn(&T) -> T);
    black_box(core::ptr::drop_in_place::<T> as unsafe fn(*mut T));
}

pub fn run_all(_n: usize) -> usize {
    cl::<Result<VecDeque<K3>, BTreeMap<u64, u8>>>();
    cl::<Result<VecDeque<K3>, BTreeMap<u64, bool>>>();
    cl::<Result<BTreeMap<u64, u8>, VecDeque<K3>>>();
    cl::<Result<BTreeMap<u64, bool>, VecDeque<K3>>>();
    cl::<Result<VecDeque<(u8, u64)>, BTreeMap<u64, u8>>>();
    cl::<Result<BTreeMap<u64, u8>, VecDeque<(u8, u64)>>>();
    cl::<Result<VecDeque<(u8, u64)>, BTreeMap<u64, bool>>>();
    cl::<Result<BTreeMap<u64, bool>, VecDeque<(u8, u64)>>>();
    0
}
