//! Keeps every reader in `types`. The program is never run.
#[cfg(test)]
mod tests;

#[cfg(not(test))]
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

fn main() { types::all(); }
