// Independently authored from #115 layout and control-flow observations. MIT.
use std::alloc::{GlobalAlloc, Layout};
struct Alloc;
unsafe extern "C" {
    fn _rjem_sdallocx(p: *mut u8, size: usize, flags: i32);
}
unsafe impl GlobalAlloc for Alloc {
    unsafe fn alloc(&self, _: Layout) -> *mut u8 {
        std::ptr::null_mut()
    }
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        unsafe { _rjem_sdallocx(p, l.size(), 0) }
    }
}
#[global_allocator]
static ALLOC: Alloc = Alloc;
#[repr(C)]
pub struct Branch {
    first: Vec<u8>,
    second: Vec<u8>,
    nested: Vec<Branch>,
    last: Vec<u8>,
    opaque: [u64; 9],
}
pub struct Entry {
    chunks: Option<Vec<[u8; 32]>>,
    branch: Branch,
    opaque: [u64; 13],
}
/// Caller must supply initialized Vec<Entry> storage when its first word is nonnegative.
/// Negative states carry no owned allocation. This is a compiler-layout experiment.
#[unsafe(no_mangle)]
pub unsafe fn pending_native(p: *mut Vec<Entry>) {
    if unsafe { p.cast::<isize>().read() } >= 0 {
        unsafe { std::ptr::drop_in_place(p) }
    }
}
