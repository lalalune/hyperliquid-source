//! Object-only probe for drop glue. No allocator is linked. The external
//! pair must support every requested layout and SizedFree's zero flag.
use projection::{Key, Row};
use std::alloc::{GlobalAlloc, Layout};
use std::collections::{BTreeMap, VecDeque};
use std::mem::ManuallyDrop;

pub enum Rows {
    Small(VecDeque<Row>),
    Large(Tree),
}
#[repr(C)]
pub struct Batch([u32; 3], Rows);

pub struct Tree(ManuallyDrop<BTreeMap<Key, f64>>);
impl Drop for Tree {
    #[inline(never)]
    fn drop(&mut self) {
        // Exclusive owner. ManuallyDrop suppresses a second destruction.
        unsafe { ManuallyDrop::drop(&mut self.0) }
    }
}

extern "C" {
    fn allocate(size: usize, align: usize) -> *mut u8;
    fn free_size(ptr: *mut u8, size: usize, flags: i32);
}
struct SizedFree;
#[global_allocator]
static ALLOC: SizedFree = SizedFree;
unsafe impl GlobalAlloc for SizedFree {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        unsafe { allocate(l.size(), l.align()) }
    }
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        unsafe { free_size(p, l.size(), 0) }
    }
}

/// # Safety
/// The pointer must own one initialized batch, consumed here.
#[no_mangle]
pub unsafe fn release(x: *mut Batch) {
    unsafe { std::ptr::drop_in_place(x) }
}
/// # Safety
/// The pointer must own one initialized collection, consumed here.
#[no_mangle]
pub unsafe fn discard(x: *mut Rows) {
    unsafe { std::ptr::drop_in_place(x) }
}
fn main() {}
