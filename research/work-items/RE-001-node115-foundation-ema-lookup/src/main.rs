//! Compiled only, never run. Field names outside the tracker are layout stand-ins.
#![allow(dead_code)]
use base::{ema_tracker::EmaTracker, l1_map::L1Map, nonnegative};
use std::hint::black_box;

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Key([u8; 20]);

/// 104 bytes with the tracker at +16.
#[repr(C)]
pub struct Row {
    head: [u64; 2],
    tracker: EmaTracker,
    tail: [u64; 6],
}

type Map = L1Map<Key, Row>;

/// Node #115 0x5a327a0.
#[inline(never)]
pub fn project(map: &mut &&Map, key: &Key) -> Option<(Key, f64)> {
    map.get(key).map(|row| (*key, nonnegative(row.tracker.value())))
}

/// A second user keeps `L1Map::get` from being folded into its only caller.
#[inline(never)]
pub fn contains(map: &Map, key: &Key) -> bool {
    map.get(key).is_some()
}

fn main() {
    black_box(project as *const ());
    black_box(contains as *const ());
}
