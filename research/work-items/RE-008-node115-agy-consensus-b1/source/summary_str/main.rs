//! Independently authored Rust reconstruction of node #115 consensus summary
//! abbreviated-JSON Display-to-String wrapper (`0x57e8870..0x57e896d`, 253 B). MIT.
use ext::*;
use std::alloc::{GlobalAlloc, Layout};
use std::fmt;
use std::hint::black_box;

struct SizedAlloc;
extern "C" {
    fn _rjem_malloc(size: usize) -> *mut u8;
    fn _rjem_mallocx(size: usize, flags: i32) -> *mut u8;
    fn _rjem_sdallocx(ptr: *mut u8, size: usize, flags: i32);
}
#[inline(always)]
fn align_flags(layout: &Layout) -> i32 {
    if layout.align() <= 16 && layout.align() <= layout.size() { 0 }
    else { layout.align().trailing_zeros() as i32 }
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

#[repr(C)]
pub struct JsonVal([u64; 9]);

impl Drop for JsonVal {
    #[inline(never)]
    fn drop(&mut self) {
        black_box(self);
        if black_box(false) { panic!(); }
    }
}

impl fmt::Display for JsonVal {
    #[inline(always)]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt_val(self as *const Self as *const u8, f)
    }
}

#[inline(never)]
fn to_abbrev_json(s: &Summary) -> JsonVal {
    black_box(s);
    assert!(black_box(true));
    JsonVal([0u64; 9])
}

#[inline(never)]
#[no_mangle]
pub fn fn_57e8870() -> String {
    let v = {
        let s = get_summary();
        to_abbrev_json(&s)
    };
    v.to_string()
}

fn main() {
    black_box(fn_57e8870 as *const ());
}
