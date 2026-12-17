//! Downstream crate: users of the consensus record lists. They are not recovered code.
use messages::*;
extern crate tikv_jemallocator;
use std::alloc::{GlobalAlloc, Layout};
use std::hint::black_box;

/// Sized jemalloc entry points under their prefixed names. Alignments of at most
/// sixteen bytes that do not exceed the size need no flags.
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
    #[inline]
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        match align_flags(&layout) {
            0 => _rjem_malloc(layout.size()),
            flags => _rjem_mallocx(layout.size(), flags),
        }
    }
    #[inline]
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        _rjem_sdallocx(ptr, layout.size(), align_flags(&layout))
    }
}

#[global_allocator]
static ALLOC: SizedAlloc = SizedAlloc;

#[inline(never)]
fn one<T>(a: T, b: T, c: &mut Option<T>) {
    drop(a);
    *c = None;
    drop(b)
}

#[inline(never)]
fn list<T>(a: Vec<T>, b: Vec<T>, c: &mut Vec<T>, d: &mut Option<Vec<T>>) {
    *d = None;
    c.clear();
    drop(a);
    drop(b)
}

#[no_mangle]
pub fn use_records() {
    users();
    map_users();
    black_box(release_buffers as fn(_, _, _));
    black_box(one::<Loaded> as fn(_, _, _));
    black_box(one::<Committed> as fn(_, _, _));
    black_box(one::<Timeout> as fn(_, _, _));
    black_box(one::<Option<Vec<Loaded>>> as fn(_, _, _));
    black_box(list::<Loaded> as fn(_, _, _, _));
    black_box(list::<Committed> as fn(_, _, _, _));
    black_box(list::<Timeout> as fn(_, _, _, _));
}

fn main() { use_records(); }
