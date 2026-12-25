
// Static ThinLTO witness of the observed 8-byte-or-lower alignment path.
// Like the C++ objects, this archive is inspected only. It is not executable.
use std::alloc::{GlobalAlloc, Layout, System};
struct Alloc;
extern "C" {
    fn _rjem_malloc(n: usize) -> *mut u8;
    fn _rjem_sdallocx(p: *mut u8, n: usize, flags: i32);
}
unsafe impl GlobalAlloc for Alloc {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        if l.align() <= 8 { _rjem_malloc(l.size()) } else { System.alloc(l) }
    }
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        if l.align() <= 8 { _rjem_sdallocx(p, l.size(), 0) } else { System.dealloc(p, l) }
    }
}
#[global_allocator]
static ALLOC: Alloc = Alloc;
