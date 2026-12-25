//! Call boundaries and the shared lazy static for the settled-rows function. MIT.
use std::hint::black_box;
use std::panic::Location;
use std::sync::LazyLock;

/// Boundary for the overflow sink `0x4524e40`.
#[inline(never)]
pub fn alert(kind: u32, at: &'static Location<'static>) {
    black_box((kind, at));
}

/// 24-byte lazy static at `0x64f01c0`.
static SHARED: LazyLock<[u64; 3]> = LazyLock::new(|| black_box([1; 3]));

/// Build the static without reading it. As a function of another crate it is inlined only at link time;
/// inlined earlier, its acquire load would make the vector's pointer be loaded again for every row.
pub fn touch() {
    LazyLock::force(&SHARED);
}

unsafe extern "C" {
    fn _rjem_mallocx(size: usize, flags: i32) -> *mut u8;
    fn _rjem_sdallocx(ptr: *mut u8, size: usize, flags: i32);
}
/// jemalloc entry points as in the node. Only declared: the comparison build is not linked.
pub struct Jemalloc;
unsafe impl std::alloc::GlobalAlloc for Jemalloc {
    #[inline]
    unsafe fn alloc(&self, layout: std::alloc::Layout) -> *mut u8 {
        unsafe { _rjem_mallocx(layout.size(), 0) }
    }
    #[inline]
    unsafe fn dealloc(&self, ptr: *mut u8, layout: std::alloc::Layout) {
        unsafe { _rjem_sdallocx(ptr, layout.size(), 0) }
    }
}
