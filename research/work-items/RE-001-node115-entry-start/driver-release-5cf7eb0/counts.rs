#![no_std]
use core::sync::atomic::{fence, AtomicUsize, Ordering};
extern "C" {
    fn free_block(ptr: usize, bytes: usize, mode: usize);
}

unsafe fn release(slot: *const usize, bytes: usize) {
    let base = *slot;
    if base != usize::MAX {
        let weak = &*(base as *const AtomicUsize).add(1);
        if weak.fetch_sub(1, Ordering::Release) == 1 {
            fence(Ordering::Acquire);
            free_block(base, bytes, 0);
        }
    }
}

#[no_mangle]
pub unsafe fn small(slot: *const usize) {
    release(slot, 16);
}

#[no_mangle]
pub unsafe fn large(slot: *const usize) {
    release(slot, 40);
}
