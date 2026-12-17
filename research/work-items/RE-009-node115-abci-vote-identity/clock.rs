#![forbid(unsafe_code)]
#![allow(dead_code)]
#[path = "../../../src/node115-base/src/l1_map.rs"]
mod l1_map;
use l1_map::{Entry, L1Map};
use std::{hint::black_box, num::NonZeroU32};
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

// Layout hypothesis for the return niche at +0x443 and copy at +0x2e6.
#[repr(C)]
struct Clock(NonZeroU32, u32, u32);
const _: () = {
    assert!(size_of::<Option<Clock>>() == 12);
    assert!(size_of::<(u64, Clock)>() == 24);
};

impl<K: Ord, V> L1Map<K, V> {
    pub fn insert_clock(&mut self, key: K, value: V) -> Option<V> {
        match self.entry(key) {
            Entry::Occupied(mut entry) => Some(entry.insert(value)),
            Entry::Vacant(entry) => {
                entry.insert(value);
                None
            }
        }
    }
}

fn main() {
    black_box(L1Map::<u64, Clock>::insert_clock as *const ());
}
