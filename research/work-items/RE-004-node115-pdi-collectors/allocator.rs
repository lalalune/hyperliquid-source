#[global_allocator]
static ALLOC: Checked = Checked;
use std::alloc::{GlobalAlloc, Layout};
struct Checked;
// SAFETY: alloc and dealloc use the same layout and backing allocator.
unsafe impl GlobalAlloc for Checked {
    #[inline(always)]
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        let p = tikv_jemallocator::Jemalloc.alloc(l);
        // SAFETY: GlobalAlloc requires the requested alignment. Null also
        // satisfies this condition, so this makes no success assumption.
        #[cfg(not(plain))]
        std::hint::assert_unchecked(p.addr() % l.align() == 0);
        p
    }
    #[inline(always)]
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        tikv_jemallocator::Jemalloc.dealloc(p, l)
    }
}
