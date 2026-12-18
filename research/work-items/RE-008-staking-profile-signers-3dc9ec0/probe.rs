// SPDX-License-Identifier: MIT
// Adapted from RE-008-staking-unit-expiry-37c0a80.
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

use std::collections::BTreeSet;
use std::sync::LazyLock;
// Only the size and forced initialization matter to this probe.
static MODE: LazyLock<[u64; 3]> = LazyLock::new(|| [0; 3]);
type Key = [u8; 20];
#[repr(C)]
pub struct Profile {
    prefix: [u8; 60],
    signer: Key,
    tail: u64,
}
#[repr(C)]
pub struct State {
    before: [u8; 0xd0],
    profiles: L1Map<Key, Profile>,
    middle: [u8; 0x90],
    jailed: BTreeSet<Key>,
    after: [u8; 0x50],
    retired: L1Map<Key, [u64; 4]>,
}
#[unsafe(no_mangle)]
pub fn restore(s: &mut State) {
    let active: BTreeSet<_> = s.profiles.values().map(|v| v.signer).collect();
    let stale: Vec<_> = s
        .jailed
        .iter()
        .copied()
        .filter(|k| !active.contains(k) && s.retired.get(k).is_none())
        .collect();
    if !stale.is_empty() {
        LazyLock::force(&MODE);
        for k in stale {
            s.jailed.remove(&k);
        }
    }
}
#[unsafe(no_mangle)]
pub fn other(v: &mut Vec<u64>, n: usize) {
    v.reserve(n)
}

#[unsafe(no_mangle)]
pub fn other2(v: &mut Vec<[u8; 3]>, n: usize) {
    v.reserve(n)
}
