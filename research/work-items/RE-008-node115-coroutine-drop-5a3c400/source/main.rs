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
    fn arc_drop_slow_a(this: *mut *mut AtomicUsize);
    fn arc_drop_slow_b(this: *mut *mut AtomicUsize);
}

#[inline(never)]
fn drop_5b4c550(p: *mut u8) { black_box(1usize); unsafe { ext_drop(p) } }
#[inline(never)]
fn drop_5a4d1a0(p: *mut u8) { unsafe { std::ptr::drop_in_place(p as *mut Rows) } }
#[inline(never)]
fn drop_5a52490(p: *mut u8) { black_box(2usize); unsafe { ext_drop(p) } }

#[repr(transparent)]
pub struct Rows { v: Vec<[u64; 2]> }
impl Drop for Rows {
    #[inline(always)]
    fn drop(&mut self) { drop_5b4c550(self as *mut Self as *mut u8) }
}

unsafe fn arc_a(this: *mut *mut AtomicUsize) {
    if (**this).fetch_sub(1, Ordering::Release) != 1 { return; }
    fence(Ordering::Acquire);
    arc_drop_slow_a(this);
}
unsafe fn arc_b(this: *mut *mut AtomicUsize) {
    let inner = &*(*(this as *const usize) as *const AtomicUsize);
    if inner.fetch_sub(1, Ordering::AcqRel) == 1 {
        arc_drop_slow_b(this);
    }
}
unsafe fn drop_arc_enum(e: *mut u8) {
    let this = e.add(8) as *mut *mut AtomicUsize;
    match *e { 0 => arc_a(this), _ => arc_b(this) }
}

struct Flags(*mut u8);
impl Drop for Flags {
    #[inline(always)]
    fn drop(&mut self) { unsafe { *self.0.add(0x199) = 0; *self.0.add(0x19b) = 0; } }
}
struct Local(*mut u8);
impl Drop for Local {
    #[inline(always)]
    fn drop(&mut self) { drop_5a4d1a0(unsafe { self.0.add(0x48) }) }
}
struct Clear(*mut u8);
impl Drop for Clear {
    #[inline(always)]
    fn drop(&mut self) { unsafe { *self.0.add(0x19a) = 0 } }
}
struct Inner(*mut u8);
impl Drop for Inner {
    #[inline(always)]
    fn drop(&mut self) { drop_5a52490(unsafe { self.0.add(0x128) }) }
}

unsafe fn inner3(p: *mut u8) {
    if *p.add(0x190) == 3 && *p.add(0x188) == 3 {
        let _inner = Inner(p);
        drop_arc_enum(p.add(0x118));
    }
}

#[inline(never)]
#[no_mangle]
pub unsafe fn drop_5a3c400(p: *mut u8) {
    match *p.add(0x198) {
        0 => std::ptr::drop_in_place(p as *mut Rows),
        3 => {
            let _flags = Flags(p);
            let _local = Local(p);
            let _clear = Clear(p);
            inner3(p);
            std::mem::forget(_clear);
            *p.add(0x19a) = 0;
            std::mem::forget(_local);
            std::ptr::drop_in_place(p.add(0x48) as *mut Rows);
        }
        _ => {}
    }
}

fn main() {
    black_box(drop_5a3c400 as *const ());
}
