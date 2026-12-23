//! Compiles the readers of a contract address map. The program is never run.
use std::hint::black_box;

mod allocator {
    use std::alloc::{GlobalAlloc, Layout};
    extern "C" {
        fn malloc(size: usize) -> *mut u8;
        fn sdallocx(p: *mut u8, size: usize, flags: i32);
    }
    struct Jemalloc;
    unsafe impl GlobalAlloc for Jemalloc {
        unsafe fn alloc(&self, l: Layout) -> *mut u8 { malloc(l.size()) }
        unsafe fn dealloc(&self, p: *mut u8, l: Layout) { sdallocx(p, l.size(), 0) }
    }
    #[global_allocator]
    static ALLOCATOR: Jemalloc = Jemalloc;
}

fn main() {
    names::other::other();
    let text = std::env::args().nth(1).unwrap_or_default();
    black_box(names::overlay(text.as_bytes()).is_ok());
    black_box(names::overlay_json(&text).is_ok());
}
