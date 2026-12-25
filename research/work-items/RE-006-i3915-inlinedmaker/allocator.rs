// SPDX-License-Identifier: MIT
// Reused from RE-006-node115-orderbook-fde-rebuild/lib_jem.rs.
/// Global allocator shim with the call shape of a jemalloc GlobalAlloc: requests whose
/// alignment is at most 16 and at most the size go to malloc, others to mallocx with the
/// alignment flag; deallocation is sized (sdallocx). The symbols stay unresolved (never run).
pub mod jemalloc_shim {
    use core::alloc::{GlobalAlloc, Layout};

    // The symbols carry the tikv-jemalloc-sys prefix. LLVM models a plain malloc declaration as
    // the C allocator, which cannot touch caller memory, and then sinks field copies across it;
    // the prefixed symbols are opaque, so copies are made before the call as in node 115
    // (observed in 0x22eea60, which reads the order user bytes before its first malloc).
    unsafe extern "C" {
        #[link_name = "_rjem_malloc"]
        fn malloc(size: usize) -> *mut u8;
        #[link_name = "_rjem_mallocx"]
        fn mallocx(size: usize, flags: i32) -> *mut u8;
        #[link_name = "_rjem_sdallocx"]
        fn sdallocx(ptr: *mut u8, size: usize, flags: i32);
    }

    const MIN_ALIGN: usize = 16;

    #[inline]
    fn flags(align: usize, size: usize) -> i32 {
        if align <= MIN_ALIGN && align <= size {
            0
        } else {
            align.trailing_zeros() as i32
        }
    }

    pub struct Jemalloc;

    // SAFETY: forwards to the C allocator ABI; the build only inspects code, nothing runs.
    unsafe impl GlobalAlloc for Jemalloc {
        #[inline]
        unsafe fn alloc(&self, l: Layout) -> *mut u8 {
            match flags(l.align(), l.size()) {
                0 => unsafe { malloc(l.size()) },
                f => unsafe { mallocx(l.size(), f) },
            }
        }

        #[inline]
        unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
            unsafe { sdallocx(p, l.size(), flags(l.align(), l.size())) }
        }
    }

    #[global_allocator]
    static ALLOC: Jemalloc = Jemalloc;
}
