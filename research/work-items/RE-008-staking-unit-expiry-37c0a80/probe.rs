// SPDX-License-Identifier: MIT
// RE-008, adapted from staking-vote-expiry-4230410 and staking-signer-rows-3dbfff0.
// SPDX-License-Identifier: MIT
// RE-008, adapted from staking identity batch 25 and reward rows.
use bridge::*;
use std::alloc::{GlobalAlloc, Layout};
unsafe extern "C" {
    fn _rjem_malloc(size: usize) -> *mut u8;
    fn _rjem_mallocx(size: usize, flags: i32) -> *mut u8;
    fn _rjem_sdallocx(ptr: *mut u8, size: usize, flags: i32);
}

fn flags(layout: Layout) -> i32 {
    let natural = layout.align() <= 16 && layout.align() <= layout.size();
    if natural {
        0
    } else {
        layout.align().trailing_zeros() as i32
    }
}

struct Jemalloc;

unsafe impl GlobalAlloc for Jemalloc {
    #[inline]
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let f = flags(layout);
        if f == 0 {
            unsafe { _rjem_malloc(layout.size()) }
        } else {
            unsafe { _rjem_mallocx(layout.size(), f) }
        }
    }
    #[inline]
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        unsafe { _rjem_sdallocx(ptr, layout.size(), flags(layout)) }
    }
}

#[global_allocator]
static ALLOCATOR: Jemalloc = Jemalloc;

type Key = [u8; 20];
pub struct Votes(L1Map<Key, Time>, L1Map<(), Time>);
#[repr(C)]
pub struct Tracker(L1Map<(), Votes>, u64);
#[unsafe(no_mangle)]
pub fn expired(rows: L1MapIter<'_, Key, Tracker>, now: Time) -> Vec<Key> {
    rows.map(|(k, v)| (*k, v))
        .filter_map(|(k, v)| {
            if let Some(votes) = v.0.get(&()) {
                if !votes
                    .0
                    .values()
                    .chain(votes.1.values())
                    .all(move |t| t.due(&now))
                {
                    return None;
                }
            }
            Some(k)
        })
        .collect()
}

#[unsafe(no_mangle)]
pub fn other(v: &mut Vec<u64>, n: usize) {
    v.reserve(n)
}

#[unsafe(no_mangle)]
pub fn other2(v: &mut Vec<[u8; 3]>, n: usize) {
    v.reserve(n)
}
