// MIT. Static ThinLTO harness only. External allocator symbols remain unlinked.
#[unsafe(no_mangle)]
pub fn check(
    v: &node115_base::votes::Votes,
    w: &node115_base::l1_map::L1Map<[u8; 20], u64>,
) -> bool {
    node115_base::votes::quorum(v, w)
}
use std::alloc::{GlobalAlloc, Layout};
unsafe extern "C" {
    fn je_rallocx(p: *mut u8, n: usize, flags: i32) -> *mut u8;
    fn je_realloc(p: *mut u8, n: usize) -> *mut u8;
    fn je_malloc(n: usize) -> *mut u8;
    fn je_mallocx(n: usize, flags: i32) -> *mut u8;
    fn je_sdallocx(p: *mut u8, n: usize, flags: i32);
}
struct Backend;
fn flags(l: Layout) -> i32 {
    if l.align() <= 16 && l.align() <= l.size() {
        0
    } else {
        l.align().trailing_zeros() as i32
    }
}
unsafe impl GlobalAlloc for Backend {
    #[inline]
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        unsafe {
            match flags(l) {
                0 => je_malloc(l.size()),
                f => je_mallocx(l.size(), f),
            }
        }
    }
    #[inline]
    unsafe fn realloc(&self, p: *mut u8, l: Layout, n: usize) -> *mut u8 {
        let requested = unsafe { Layout::from_size_align_unchecked(n, l.align()) };
        unsafe {
            match flags(requested) {
                0 => je_realloc(p, n),
                f => je_rallocx(p, n, f),
            }
        }
    }
    #[inline]
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        unsafe { je_sdallocx(p, l.size(), flags(l)) }
    }
}
#[global_allocator]
static ALLOC: Backend = Backend;
