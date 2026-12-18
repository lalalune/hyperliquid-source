// SPDX-License-Identifier: MIT
// Allocator declarations adapted from RE-001-node115-l1-margin-closure/margin.rs.
#![allow(unsafe_op_in_unsafe_fn)]
use std::alloc::{GlobalAlloc, Layout};
// Static codegen probe. The linked jemalloc implementation is outside this build.
struct Jem;
unsafe extern "C" {
    fn _rjem_realloc(p: *mut u8, s: usize) -> *mut u8;
    fn _rjem_rallocx(p: *mut u8, s: usize, f: i32) -> *mut u8;
    fn _rjem_malloc(s: usize) -> *mut u8;
    fn _rjem_mallocx(s: usize, f: i32) -> *mut u8;
    fn _rjem_sdallocx(p: *mut u8, s: usize, f: i32);
}
unsafe impl GlobalAlloc for Jem {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        if l.align() <= 16 && l.align() <= l.size() {
            _rjem_malloc(l.size())
        } else {
            _rjem_mallocx(l.size(), l.align().trailing_zeros() as i32)
        }
    }
    unsafe fn realloc(&self, p: *mut u8, l: Layout, s: usize) -> *mut u8 {
        if l.align() <= 16 && l.align() <= s {
            _rjem_realloc(p, s)
        } else {
            _rjem_rallocx(p, s, l.align().trailing_zeros() as i32)
        }
    }
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        let flags = if l.align() <= 16 && l.align() <= l.size() {
            0
        } else {
            l.align().trailing_zeros() as i32
        };
        _rjem_sdallocx(p, l.size(), flags)
    }
}
#[global_allocator]
static ALLOC: Jem = Jem;
#[path = "../../../src/node115-base/src/l1_map.rs"]
pub mod l1_map;
use l1_map::Iter;
#[cfg(not(wrong_status))]
const KEEP: u8 = 0;
#[cfg(wrong_status)]
const KEEP: u8 = 1;
#[unsafe(no_mangle)]
pub fn tokens(rows: Iter<'_, u64, u8>) -> Vec<u64> {
    rows.filter(|(_, status)| **status == KEEP)
        .map(|(key, _)| *key)
        .collect()
}
#[unsafe(no_mangle)]
pub fn next_token(rows: &mut std::collections::btree_map::Iter<'_, u64, u8>) -> Option<u64> {
    rows.next().map(|(key, _)| *key)
}
#[unsafe(no_mangle)]
pub fn reserve(rows: &mut Vec<u64>, more: usize) {
    rows.reserve(more)
}
