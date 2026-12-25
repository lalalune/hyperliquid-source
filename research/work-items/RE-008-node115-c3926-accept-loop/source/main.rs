//! Allocator shim and uses that keep the compared function. MIT.
use std::alloc::{GlobalAlloc, Layout};
use std::hint::black_box;
unsafe extern "C" {
    fn _rjem_malloc(size: usize) -> *mut u8;
    fn _rjem_mallocx(size: usize, flags: i32) -> *mut u8;
    fn _rjem_sdallocx(at: *mut u8, size: usize, flags: i32);
}
/// Calls jemalloc as tikv-jemallocator does. The symbols stay undefined: nothing is linked.
struct Jemalloc;
fn flags(l: &Layout) -> i32 { if l.align() <= 16 && l.align() <= l.size() { 0 } else { l.align().trailing_zeros() as i32 } }
unsafe impl GlobalAlloc for Jemalloc {
    #[inline]
    unsafe fn alloc(&self, l: Layout) -> *mut u8 { unsafe { match flags(&l) { 0 => _rjem_malloc(l.size()), f => _rjem_mallocx(l.size(), f) } } }
    #[inline]
    unsafe fn dealloc(&self, at: *mut u8, l: Layout) { unsafe { _rjem_sdallocx(at, l.size(), flags(&l)) } }
}
#[global_allocator]
static ALLOCATOR: Jemalloc = Jemalloc;
fn main() { black_box(server::accept_loop as fn(_, _, _, _, _, _, _, _, _, _, _, _) -> _); black_box(server::others as fn(_, _, &_, &_)); black_box(base::roots as fn()); }
