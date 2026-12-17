//! Object-only clean-room probe for five small #115 helpers. Never linked or run.
//! tikv-jemallocator 0.6 maps a layout with align <= 16 and align <= size to flags 0.
use std::alloc::{GlobalAlloc, Layout};
struct Jemalloc;
#[global_allocator]
static ALLOC: Jemalloc = Jemalloc;

unsafe extern "C" {
    fn _rjem_malloc(size: usize) -> *mut u8;
    fn _rjem_mallocx(size: usize, flags: i32) -> *mut u8;
    fn _rjem_sdallocx(ptr: *mut u8, size: usize, flags: i32);
}
fn flags(l: &Layout) -> i32 {
    if l.align() <= 16 && l.align() <= l.size() { 0 } else { l.align().trailing_zeros() as i32 }
}
// SAFETY: object-only ABI model; the comparison never executes this code.
unsafe impl GlobalAlloc for Jemalloc {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        unsafe { match flags(&l) { 0 => _rjem_malloc(l.size()), f => _rjem_mallocx(l.size(), f) } }
    }
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        unsafe { _rjem_sdallocx(p, l.size(), flags(&l)) }
    }
}

// Release of a Vec buffer {cap, ptr, ..} whose element is 288, 512, 352 or 328 bytes, align 8.
// The element type is unknown; [u64; N] fixes only size and alignment.
pub unsafe fn release_288(p: *mut Vec<[u64; 36]>) { unsafe { core::ptr::drop_in_place(p) } }
pub unsafe fn release_512(p: *mut Vec<[u64; 64]>) { unsafe { core::ptr::drop_in_place(p) } }
pub unsafe fn release_352(p: *mut Vec<[u64; 44]>) { unsafe { core::ptr::drop_in_place(p) } }
pub unsafe fn release_328(p: *mut Vec<[u64; 41]>) { unsafe { core::ptr::drop_in_place(p) } }

// <&String as Debug>::fmt forwards (ptr, len) to <str as Debug>::fmt.
pub fn debug_string_ref(s: &&String, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
    std::fmt::Debug::fmt(s, f)
}
