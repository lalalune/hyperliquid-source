// Independently authored from node #115 layout and destructor observations. MIT.
#![allow(dead_code)]
use std::collections::{BTreeMap, VecDeque};
#[derive(Debug)]
pub enum History { Tree(BTreeMap<[u8;20], [u32;3]>), Compact(VecDeque<([u8;20], [u32;3])>) }
#[repr(C)]
pub struct Row {
    pub key: [u8;24],
    pub code: String,
    pub history: History,
    pub counters: [u64;3],
}
#[cfg(not(test_allocator))]
mod allocator {
    use std::alloc::{GlobalAlloc, Layout, System};
    unsafe extern "C" { fn release(pointer: *mut u8, size: usize, flags: usize); }
    pub struct Alloc;
    unsafe impl GlobalAlloc for Alloc {
        unsafe fn alloc(&self, layout: Layout) -> *mut u8 { unsafe { System.alloc(layout) } }
        unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
            unsafe { release(ptr, layout.size(), 0) }
        }
    }
}
#[cfg(not(test_allocator))]
#[global_allocator]
static ALLOC: allocator::Alloc = allocator::Alloc;
// Comparison builds are never executed: their allocation half is not paired
// with the captured allocator. Runtime fixtures use an audited test allocator.
#[unsafe(no_mangle)]
pub unsafe fn drop_referrer(row: *mut Row) { unsafe { std::ptr::drop_in_place(row); } }
#[unsafe(no_mangle)]
pub fn referrer_destructor() -> unsafe fn(*mut Row) { std::ptr::drop_in_place::<Row> }
