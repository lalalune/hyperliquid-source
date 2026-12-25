//! Allocator shim and a caller that keeps the compared functions. MIT.
use node::liner;
use serde_json::Value;
use std::alloc::{GlobalAlloc, Layout};
unsafe extern "C" {
    fn _rjem_malloc(size: usize) -> *mut u8;
    fn _rjem_mallocx(size: usize, flags: i32) -> *mut u8;
    fn _rjem_realloc(at: *mut u8, size: usize) -> *mut u8;
    fn _rjem_rallocx(at: *mut u8, size: usize, flags: i32) -> *mut u8;
    fn _rjem_sdallocx(at: *mut u8, size: usize, flags: i32);
}
/// Calls jemalloc as tikv-jemallocator does. The symbols stay undefined: nothing is linked.
struct Jemalloc;
fn flags(size: usize, align: usize) -> i32 { if align <= 16 && align <= size { 0 } else { align.trailing_zeros() as i32 } }
unsafe impl GlobalAlloc for Jemalloc {
    #[inline]
    unsafe fn alloc(&self, l: Layout) -> *mut u8 { unsafe { match flags(l.size(), l.align()) { 0 => _rjem_malloc(l.size()), f => _rjem_mallocx(l.size(), f) } } }
    #[inline]
    unsafe fn dealloc(&self, at: *mut u8, l: Layout) { unsafe { _rjem_sdallocx(at, l.size(), flags(l.size(), l.align())) } }
    #[inline]
    unsafe fn realloc(&self, at: *mut u8, l: Layout, size: usize) -> *mut u8 { unsafe { match flags(size, l.align()) { 0 => _rjem_realloc(at, size), f => _rjem_rallocx(at, size, f) } } }
}
#[global_allocator]
static ALLOCATOR: Jemalloc = Jemalloc;
fn main() {
    let value: Value = std::env::args().map(Value::String).collect();
    println!("{} {}", liner::room(value.to_string().len()).len(), liner::line(value));
}
