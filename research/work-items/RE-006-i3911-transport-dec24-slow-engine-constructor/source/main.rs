//! Link root for the probe. It is compiled, never run. The allocator is a thin
//! adapter over jemalloc's `_rjem_*` symbols, as in tikv-jemallocator.
use std::alloc::{GlobalAlloc, Layout};
use std::hint::black_box;

unsafe extern "C" {
    fn _rjem_malloc(size: usize) -> *mut u8;
    fn _rjem_mallocx(size: usize, flags: i32) -> *mut u8;
    fn _rjem_sdallocx(ptr: *mut u8, size: usize, flags: i32);
}

struct Jemalloc;
#[global_allocator]
static ALLOCATOR: Jemalloc = Jemalloc;

#[inline(always)]
fn flags(layout: &Layout) -> i32 {
    if layout.align() <= 16 && layout.align() <= layout.size() {
        0
    } else {
        layout.align().trailing_zeros() as i32
    }
}

unsafe impl GlobalAlloc for Jemalloc {
    #[inline]
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let flags = flags(&layout);
        unsafe {
            if flags == 0 {
                _rjem_malloc(layout.size())
            } else {
                _rjem_mallocx(layout.size(), flags)
            }
        }
    }

    #[inline]
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        unsafe { _rjem_sdallocx(ptr, layout.size(), flags(&layout)) }
    }
}

fn main() {
    black_box(lk::SlowEngine::new as *const ());
    black_box(lk::discard as *const ());
    black_box(lk::more as *const ());
    black_box(lk::FastEngine::new as *const ());
    black_box(std::ptr::drop_in_place::<lk::SlowEngine> as *const ());
    black_box(std::ptr::drop_in_place::<lk::FastEngine> as *const ());
}
