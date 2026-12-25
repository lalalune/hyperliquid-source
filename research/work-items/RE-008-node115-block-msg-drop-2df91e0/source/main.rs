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
}
extern "C" {
    fn arc_drop_slow(this: *mut *mut AtomicUsize);
}

#[inline(never)]
fn drop_2e00890(p: *mut u8) { black_box(1usize); unsafe { ext_drop(p) } }
#[inline(never)]
fn drop_2313280(p: *mut u8) { black_box(2usize); unsafe { ext_drop(p) } }
#[inline(never)]
fn drop_22fdb10(p: *mut u8) { black_box(3usize); unsafe { ext_drop(p) } }

pub struct BoxRaw(*mut u8);
impl Drop for BoxRaw {
    #[inline(always)]
    fn drop(&mut self) { drop_2e00890(self.0) }
}

pub struct ArcRaw(*mut AtomicUsize);
impl Drop for ArcRaw {
    #[inline(always)]
    fn drop(&mut self) {
        unsafe {
            if (*self.0).fetch_sub(1, Ordering::Release) != 1 {
                return;
            }
            fence(Ordering::Acquire);
            arc_drop_slow(&mut self.0);
        }
    }
}

pub struct Head([u64; 47]);
impl Drop for Head {
    #[inline(always)]
    fn drop(&mut self) { drop_2313280(self as *mut Self as *mut u8) }
}
pub struct Tail([u64; 7]);
impl Drop for Tail {
    #[inline(always)]
    fn drop(&mut self) { drop_22fdb10(self as *mut Self as *mut u8) }
}
#[repr(C)]
pub struct Row { pub head: Head, pub tail: Tail }

pub enum Msg { Boxed(BoxRaw), Shared(ArcRaw), Rows(Vec<Row>), Empty }

#[inline(never)]
#[no_mangle]
pub unsafe fn drop_2df91e0(p: &mut Msg) {
    std::ptr::drop_in_place(p)
}

fn main() {
    black_box(std::ptr::drop_in_place::<Msg> as unsafe fn(*mut Msg));
}
