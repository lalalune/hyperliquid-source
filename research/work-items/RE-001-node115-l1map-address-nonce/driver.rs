use std::alloc::{GlobalAlloc, Layout};
struct Alloc;
#[global_allocator]
static ALLOC: Alloc = Alloc;
unsafe extern "C" {
    fn _rjem_malloc(n: usize) -> *mut u8;
    fn _rjem_sdallocx(p: *mut u8, n: usize, f: i32);
}
unsafe impl GlobalAlloc for Alloc {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        unsafe { _rjem_malloc(l.size()) }
    }
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        unsafe { _rjem_sdallocx(p, l.size(), 0) }
    }
}
#[unsafe(no_mangle)]
pub fn retain() {
    std::hint::black_box(ring::keep_queue());
    std::hint::black_box(ring::keep_map2());
}
