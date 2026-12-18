//! MIT. Independent ownership recovery for node #115 ELF VA 0x35c3610.
use std::collections::LinkedList;
#[repr(C)]
pub struct Record {
    pub words: [u64; 5],
    pub user: [u8; 20],
    pub time: [u32; 3],
}
#[repr(C)]
pub struct Row {
    pub user: [u8; 20],
    pub records: Vec<Record>,
    pub total: i64,
    pub summary: [u64; 6],
}
/// Consumes the serial mapper's collector. Empty reserved vectors are released;
/// a populated vector moves unchanged into exactly one linked-list node.
#[no_mangle]
pub fn funding_complete(rows: Vec<Row>) -> LinkedList<Vec<Row>> {
    let mut chunks = LinkedList::new();
    if !rows.is_empty() {
        chunks.push_back(rows);
    }
    chunks
}

use std::alloc::{GlobalAlloc, Layout};
struct FundingAllocator;
extern "C" {
    fn funding_allocate(bytes: usize) -> *mut u8;
    fn funding_release(pointer: *mut u8, bytes: usize, flags: usize);
}
unsafe impl GlobalAlloc for FundingAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        funding_allocate(layout.size())
    }
    unsafe fn dealloc(&self, pointer: *mut u8, layout: Layout) {
        funding_release(pointer, layout.size(), 0)
    }
}
#[global_allocator]
static ALLOCATOR: FundingAllocator = FundingAllocator;
