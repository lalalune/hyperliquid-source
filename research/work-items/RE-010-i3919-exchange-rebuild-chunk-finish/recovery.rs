//! Independent MIT recovery of the funding folder's owning chunk completion.
use std::alloc::{GlobalAlloc, Layout};
use std::collections::LinkedList;
struct Allocator;
extern "C" {
    fn funding_allocate(bytes: usize) -> *mut u8;
    fn funding_release(pointer: *mut u8, bytes: usize, flags: usize);
}
unsafe impl GlobalAlloc for Allocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        funding_allocate(layout.size())
    }
    unsafe fn dealloc(&self, pointer: *mut u8, layout: Layout) {
        funding_release(pointer, layout.size(), 0)
    }
}
#[global_allocator]
static ALLOCATOR: Allocator = Allocator;
#[repr(C)]
pub struct Record(pub [u64; 9]);
#[repr(C)]
pub struct Row {
    pub user: [u8; 20],
    pub records: Vec<Record>,
    pub summary: [u64; 7],
}
/// Consumes a folder's rows. Empty reserved storage is dropped; a nonempty
/// vector is moved intact into one list node. Inner allocations remain owned.
#[no_mangle]
pub fn funding_finish(rows: Vec<Row>) -> LinkedList<Vec<Row>> {
    let mut chunks = LinkedList::new();
    if !rows.is_empty() {
        chunks.push_back(rows);
    }
    chunks
}
