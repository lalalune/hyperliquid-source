// SPDX-License-Identifier: MIT
// Static code generation only.
use types::*;
#[unsafe(no_mangle)]
pub fn queue(rows: Vec<(Time, Vec<Withdrawal>)>) -> Option<Queue> {
    Queue::from_unique_rows(rows)
}
#[unsafe(no_mangle)]
pub fn users(rows: Vec<(User, Inner)>) -> Option<Accounts> {
    Accounts::from_unique_rows(rows)
}
#[unsafe(no_mangle)]
pub fn clear(rows: Vec<(Time, Vec<Withdrawal>)>) {
    drop(rows)
}
struct Heap;
#[global_allocator]
static H: Heap = Heap;
unsafe extern "C" {
    fn allocate(n: usize, align: usize) -> *mut u8;
    fn release(p: *mut u8, n: usize, f: i32);
}
unsafe impl std::alloc::GlobalAlloc for Heap {
    unsafe fn alloc(&self, l: std::alloc::Layout) -> *mut u8 {
        unsafe { allocate(l.size(), l.align()) }
    }
    unsafe fn dealloc(&self, p: *mut u8, l: std::alloc::Layout) {
        unsafe { release(p, l.size(), 0) }
    }
}
