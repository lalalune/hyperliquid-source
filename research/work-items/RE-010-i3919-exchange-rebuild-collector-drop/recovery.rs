//! Independent MIT recovery of funding collector ownership, node #115.
//! The target release ABI takes zero flags. Its allocator is an external boundary.
use std::alloc::{GlobalAlloc, Layout, System};

pub struct TargetAllocator;
extern "C" {
    fn funding_release(pointer: *mut u8, bytes: usize, flags: usize);
}
unsafe impl GlobalAlloc for TargetAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        System.alloc(layout)
    }
    unsafe fn dealloc(&self, pointer: *mut u8, layout: Layout) {
        funding_release(pointer, layout.size(), 0)
    }
}
#[global_allocator]
static ALLOCATOR: TargetAllocator = TargetAllocator;

#[repr(C)]
pub struct Record {
    pub asset: u64,
    pub payment: i64,
    pub size: i64,
    pub rate: f64,
    pub notional: i64,
    pub user: [u8; 20],
    pub time: [u32; 3],
}
#[repr(C)]
pub struct Largest {
    pub present: u64,
    pub asset: u64,
    pub absolute_notional: u64,
    pub user: [u8; 20],
}
#[repr(C)]
pub struct AccountResult {
    pub user: [u8; 20],
    pub records: Vec<Record>,
    pub total_payment: i64,
    pub largest: Largest,
}
/// Release initialized rows, then the outer allocation. The supplied object
/// must be valid, uniquely owned, and never accessed or dropped afterward.
#[no_mangle]
pub unsafe fn funding_drop(rows: *mut Vec<AccountResult>) {
    std::ptr::drop_in_place(rows)
}
