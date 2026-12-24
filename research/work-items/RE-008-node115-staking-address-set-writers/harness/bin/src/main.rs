//! Entry point that keeps the host alive and names the node's allocator. Never linked or run.
use std::alloc::{GlobalAlloc, Layout};

extern "C" {
    fn _rjem_malloc(size: usize) -> *mut u8;
    fn _rjem_mallocx(size: usize, flags: i32) -> *mut u8;
    fn _rjem_calloc(count: usize, size: usize) -> *mut u8;
    fn _rjem_realloc(at: *mut u8, size: usize) -> *mut u8;
    fn _rjem_rallocx(at: *mut u8, size: usize, flags: i32) -> *mut u8;
    fn _rjem_sdallocx(at: *mut u8, size: usize, flags: i32);
}

struct Jemalloc;

fn flags(layout: &Layout, size: usize) -> i32 {
    if layout.align() <= 16 && layout.align() <= size { 0 } else { layout.align().trailing_zeros() as i32 }
}

unsafe impl GlobalAlloc for Jemalloc {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        match flags(&layout, layout.size()) {
            0 => _rjem_malloc(layout.size()),
            f => _rjem_mallocx(layout.size(), f),
        }
    }
    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        match flags(&layout, layout.size()) {
            0 => _rjem_calloc(1, layout.size()),
            f => _rjem_mallocx(layout.size(), f | 0x40),
        }
    }
    unsafe fn dealloc(&self, at: *mut u8, layout: Layout) {
        _rjem_sdallocx(at, layout.size(), flags(&layout, layout.size()))
    }
    unsafe fn realloc(&self, at: *mut u8, layout: Layout, size: usize) -> *mut u8 {
        match flags(&layout, size) {
            0 => _rjem_realloc(at, size),
            f => _rjem_rallocx(at, size, f),
        }
    }
}

#[global_allocator]
static GLOBAL: Jemalloc = Jemalloc;

fn main() {
    if let Some(text) = std::env::args().nth(1) {
        println!("{}", address_set_host::run(&text));
    }
}
