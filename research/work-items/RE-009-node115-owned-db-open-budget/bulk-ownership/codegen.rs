#![no_std]
extern crate alloc;
#[path = "../../../../src/node115-owned-db-open/family.rs"]
pub mod family;
#[path = "../../../../src/node115-owned-db-open/resources.rs"]
pub mod resources;
#[path = "../../../../src/node115-owned-db-open/retention.rs"]
pub mod retention;
use alloc::{collections::BTreeMap, string::String};
use core::alloc::{GlobalAlloc, Layout};
struct Heap;
extern "C" {
    fn sdallocx(p: *mut u8, n: usize, flags: i32);
    fn malloc(n: usize) -> *mut u8;
    fn mallocx(n: usize, flags: i32) -> *mut u8;
    fn destroy(h: usize);
}
unsafe impl GlobalAlloc for Heap {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        if flags(l) == 0 {
            malloc(l.size())
        } else {
            mallocx(l.size(), flags(l))
        }
    }
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        sdallocx(p, l.size(), flags(l))
    }
}
fn flags(l: Layout) -> i32 {
    if l.align() <= 16 && l.align() <= l.size() {
        0
    } else {
        l.align().trailing_zeros() as i32
    }
}
#[global_allocator]
static GLOBAL: Heap = Heap;
pub struct Handle(usize);
impl Drop for Handle {
    fn drop(&mut self) {
        unsafe { destroy(self.0) }
    }
}
#[no_mangle]
pub fn rebuild(x: BTreeMap<String, usize>) -> BTreeMap<String, Handle> {
    family::wrap_families(x, Handle)
}
