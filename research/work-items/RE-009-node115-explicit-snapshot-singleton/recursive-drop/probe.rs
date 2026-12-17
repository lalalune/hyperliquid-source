//! Object-only Rust layout experiment. Never link or run.
extern "C" {
    fn reserve(size: usize, align: usize) -> *mut u8;
    fn release(addr: u64, bytes: u64, extra: u64);
}
#[repr(C)]
pub struct Block(u64, u64, u64);
impl Drop for Block {
    fn drop(&mut self) {
        if self.0 != 0 {
            unsafe { release(self.1, self.0, 0) }
        }
    }
}
#[repr(C)]
pub struct Record(Block, Block, Vec<Record>, Block, [u64; 9]);
#[no_mangle]
pub fn destroy(record: Record) {
    drop(record);
}
use std::alloc::{GlobalAlloc, Layout};
struct Storage;
#[global_allocator]
static ALLOC: Storage = Storage;
unsafe impl GlobalAlloc for Storage {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        reserve(l.size(), l.align())
    }
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        release(p as u64, l.size() as u64, 0)
    }
}
