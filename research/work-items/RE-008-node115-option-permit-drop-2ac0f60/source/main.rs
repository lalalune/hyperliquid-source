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
    fn permit_release(permit: &Permit);
    fn arc_drop_slow(this: *mut *mut AtomicUsize);
}

pub struct ArcRaw(std::ptr::NonNull<AtomicUsize>);
impl Drop for ArcRaw {
    #[inline(always)]
    fn drop(&mut self) {
        unsafe {
            if self.0.as_ref().fetch_sub(1, Ordering::Release) != 1 {
                return;
            }
            fence(Ordering::Acquire);
            arc_drop_slow(&mut self.0 as *mut _ as *mut *mut AtomicUsize);
        }
    }
}

pub struct Permit { pub sem: ArcRaw }
impl Drop for Permit {
    #[inline(always)]
    fn drop(&mut self) { unsafe { permit_release(self) } }
}

fn main() {
    black_box(std::ptr::drop_in_place::<Option<Permit>> as unsafe fn(*mut Option<Permit>));
}
