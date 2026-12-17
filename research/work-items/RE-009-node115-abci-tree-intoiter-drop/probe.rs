use std::alloc::{GlobalAlloc, Layout};

unsafe extern "C" {
    fn malloc(size: usize) -> *mut u8;
    fn mallocx(size: usize, flags: i32) -> *mut u8;
    fn sdallocx(ptr: *mut u8, size: usize, flags: i32);
}

struct Jemalloc;

fn flags(l: Layout) -> i32 {
    if l.align() <= 16 && l.align() <= l.size() { 0 } else { l.align().trailing_zeros() as i32 }
}

unsafe impl GlobalAlloc for Jemalloc {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        match flags(l) {
            0 => unsafe { malloc(l.size()) },
            f => unsafe { mallocx(l.size(), f) },
        }
    }
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        unsafe { sdallocx(p, l.size(), flags(l)) }
    }
}

#[cfg_attr(not(test), global_allocator)]
#[cfg_attr(test, allow(dead_code))]
static ALLOCATOR: Jemalloc = Jemalloc;

use std::io::{BufWriter, Write};

#[repr(C)]
pub struct Tree {
    _a: String,
    _b: String,
    _c: String,
    _kids: Vec<Tree>,
    _n: u64,
}
const _: () = assert!(std::mem::size_of::<Tree>() == 0x68);

#[inline(never)]
pub fn consume(it: std::vec::IntoIter<Tree>) {
    drop(std::hint::black_box(it));
}

fn main() {
    std::hint::black_box(consume as *const ());
}
