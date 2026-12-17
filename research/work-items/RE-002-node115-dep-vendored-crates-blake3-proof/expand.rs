// Compile only. The two external jemalloc symbols are intentionally unresolved.
use std::alloc::{GlobalAlloc, Layout};

#[inline(never)]
fn expand(encoded: Vec<u8>) -> [u8; 2048] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(&encoded);
    let mut output = [0; 2048];
    hasher.finalize_xof().fill(&mut output);
    output
}

#[no_mangle]
pub fn driver(encoded: Vec<u8>) {
    std::hint::black_box(expand(encoded));
}

extern "C" {
    fn _rjem_mallocx(size: usize, flags: i32) -> *mut u8;
    fn _rjem_sdallocx(ptr: *mut u8, size: usize, flags: i32);
}

struct Probe;
#[global_allocator]
static ALLOCATOR: Probe = Probe;

// MALLOCX_LG_ALIGN for the requested power-of-two alignment.
unsafe impl GlobalAlloc for Probe {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        _rjem_mallocx(layout.size(), layout.align().trailing_zeros() as i32)
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        _rjem_sdallocx(ptr, layout.size(), layout.align().trailing_zeros() as i32)
    }
}
