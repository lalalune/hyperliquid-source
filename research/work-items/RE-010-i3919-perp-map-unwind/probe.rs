// Adapted from RE-010-node115-liquidation-drop/drop.rs with explicit exports.
#[cfg(not(test))]
mod allocator {
    use std::alloc::{GlobalAlloc, Layout};
    struct SizedAlloc;
    extern "C" {
        fn _rjem_mallocx(size: usize, flags: i32) -> *mut u8;
        fn _rjem_sdallocx(ptr: *mut u8, size: usize, flags: i32);
    }
    unsafe impl GlobalAlloc for SizedAlloc {
        unsafe fn alloc(&self, l: Layout) -> *mut u8 {
            _rjem_mallocx(
                l.size(),
                if l.align() <= 16 && l.size() >= l.align() {
                    0
                } else {
                    l.align().trailing_zeros() as i32
                },
            )
        }
        unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
            _rjem_sdallocx(
                p,
                l.size(),
                if l.align() <= 16 && l.size() >= l.align() {
                    0
                } else {
                    l.align().trailing_zeros() as i32
                },
            )
        }
    }
    #[global_allocator]
    static A: SizedAlloc = SizedAlloc;
}
use std::collections::{BTreeMap, VecDeque};
type Key = [u8; 20];

pub enum Map {
    Small(VecDeque<(Key, u64)>),
    Large(BTreeMap<Key, u64>),
}

// Drop order follows declaration order. rustc places the vector first in memory.
pub struct State {
    pub rows: Map,
    pub keys: Vec<Key>,
}
#[no_mangle]
pub unsafe fn second(p: *mut State) {
    std::ptr::drop_in_place(p)
}
#[no_mangle]
pub unsafe fn extra(p: *mut BTreeMap<Key, u64>) {
    std::ptr::drop_in_place(p)
}
