// Upstream crate of the probe, compiled as an rlib by build.sh and never run. It stands for the allocator crate
// the node links (tikv-jemallocator); with the GlobalAlloc impl in the final crate the landing pad keeps the
// Box of dyn Any + Send deallocation out of line instead of inlining it as the node does.
#![allow(non_camel_case_types, dead_code)]
use std::alloc::{GlobalAlloc, Layout};

// The node links jemalloc through its sized-deallocation ABI; this allocator calls the same entry points. Its
// GlobalAlloc impl lives in an upstream crate, as tikv-jemallocator's does; with the impl in the final crate the
// landing pad of 0x2de7030 keeps <Box<dyn Any + Send> as Drop>::drop out of line instead.
extern "C" {
    fn _rjem_malloc(size: usize) -> *mut u8;
    fn _rjem_mallocx(size: usize, flags: i32) -> *mut u8;
    fn _rjem_sdallocx(ptr: *mut u8, size: usize, flags: i32);
}
pub struct Jemalloc;
#[inline]
fn flags(l: &Layout) -> i32 { if l.align() <= 16 && l.align() <= l.size() { 0 } else { l.align().trailing_zeros() as i32 } }
unsafe impl GlobalAlloc for Jemalloc {
    #[inline]
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        let f = flags(&l);
        if f == 0 { _rjem_malloc(l.size()) } else { _rjem_mallocx(l.size(), f) }
    }
    #[inline]
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) { _rjem_sdallocx(p, l.size(), flags(&l)) }
}
#[global_allocator]
static GLOBAL: Jemalloc = Jemalloc;

