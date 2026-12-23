use std::alloc::{GlobalAlloc, Layout};
use std::hint::black_box;
struct SizedAlloc;

extern "C" {
    fn _rjem_malloc(size: usize) -> *mut u8;
    fn _rjem_mallocx(size: usize, flags: i32) -> *mut u8;
    fn _rjem_sdallocx(ptr: *mut u8, size: usize, flags: i32);
}

#[inline(always)]
fn align_flags(layout: &Layout) -> i32 {
    if layout.align() <= 16 && layout.align() <= layout.size() {
        0
    } else {
        layout.align().trailing_zeros() as i32
    }
}

unsafe impl GlobalAlloc for SizedAlloc {
    #[inline(always)]
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        match align_flags(&layout) {
            0 => _rjem_malloc(layout.size()),
            flags => _rjem_mallocx(layout.size(), flags),
        }
    }

    #[inline(always)]
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        _rjem_sdallocx(ptr, layout.size(), align_flags(&layout))
    }
}

#[global_allocator]
static ALLOC: SizedAlloc = SizedAlloc;

use std::sync::atomic::{fence, AtomicUsize, Ordering};

extern "Rust" {
    fn ext_drop(p: *mut u8);
    fn arc_drop_slow(this: *mut *mut AtomicUsize);
}

#[inline(never)]
fn drop_5a3a8d0(p: *mut u8) { black_box(1usize); unsafe { ext_drop(p) } }

struct ArcField(*mut u8);
impl Drop for ArcField {
    #[inline(always)]
    fn drop(&mut self) {
        unsafe {
            let this = self.0.add(0x20) as *mut *mut AtomicUsize;
            if (**this).fetch_sub(1, Ordering::Release) != 1 {
                return;
            }
            fence(Ordering::Acquire);
            arc_drop_slow(this);
        }
    }
}

#[inline(never)]
#[no_mangle]
pub unsafe fn drop_5a5c580(p: *mut u8) {
    match *p.add(0x58) {
        0 => {
            let _arc = ArcField(p);
            drop_5a3a8d0(p);
        }
        3 => {
            let _arc = ArcField(p);
            drop_5a3a8d0(p);
        }
        _ => {}
    }
}

fn main() {
    black_box(drop_5a5c580 as *const ());
}
