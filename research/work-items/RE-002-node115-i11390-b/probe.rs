// SPDX-License-Identifier: MIT
use std::alloc::{GlobalAlloc, Layout};

struct Adapter;
extern "C" {
    fn _rjem_mallocx(size: usize, flags: i32) -> *mut u8;
    fn _rjem_sdallocx(p: *mut u8, size: usize, flags: i32);
}
#[global_allocator]
static GLOBAL: Adapter = Adapter;
unsafe impl GlobalAlloc for Adapter {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        _rjem_mallocx(l.size(), l.align().trailing_zeros() as i32)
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
#[no_mangle]
pub fn dispatch(job: Box<dyn FnOnce() + Send>) {
    job();
    std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::Acquire);
}
fn main() {
    std::hint::black_box(dispatch as *const ());
}
