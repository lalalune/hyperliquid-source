// MIT. Independent bounded reconstruction; allocator entry points are unresolved.
use std::alloc::{GlobalAlloc, Layout};
unsafe extern "C" {
    fn release(data: *mut u8, size: usize, align_log: u32);
    fn allocate(size: usize, align: usize) -> *mut u8;
}
struct Allocator;
unsafe impl GlobalAlloc for Allocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 { allocate(layout.size(), layout.align()) }
    unsafe fn dealloc(&self, data: *mut u8, layout: Layout) {
        let align = layout.align();
        let log = if align <= 16 && align <= layout.size() { 0 } else { align.trailing_zeros() };
        release(data, layout.size(), log);
    }
}
#[global_allocator]
static ALLOCATOR: Allocator = Allocator;
pub trait Erased {}
#[unsafe(no_mangle)]
pub fn release_owner(owner: Option<Box<dyn Erased>>) { drop(owner); }
