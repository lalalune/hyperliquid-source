// MIT. RE-008 node 115 L1Map<K, V>::entry reproduction (0x3cd6600). See README.md.
#![allow(dead_code)]
mod jem {
    //! Stand-in for a tikv-jemallocator style global allocator: malloc for small aligned layouts,
    //! mallocx otherwise, sdallocx on free. Its calls become GOT calls in the compiled body.
    use std::alloc::{GlobalAlloc, Layout};
    pub struct Jemalloc;
    #[global_allocator]
    static ALLOC: Jemalloc = Jemalloc;
    unsafe extern "C" {
        fn _rjem_malloc(size: usize) -> *mut u8;
        fn _rjem_mallocx(size: usize, flags: i32) -> *mut u8;
        fn _rjem_sdallocx(ptr: *mut u8, size: usize, flags: i32);
    }
    fn flags(layout: Layout) -> i32 {
        if layout.align() <= 16 && layout.align() <= layout.size() { 0 } else { layout.align().trailing_zeros() as i32 }
    }
    unsafe impl GlobalAlloc for Jemalloc {
        unsafe fn alloc(&self, l: Layout) -> *mut u8 {
            let f = flags(l);
            if f == 0 { unsafe { _rjem_malloc(l.size()) } } else { unsafe { _rjem_mallocx(l.size(), f) } }
        }
        unsafe fn dealloc(&self, p: *mut u8, l: Layout) { unsafe { _rjem_sdallocx(p, l.size(), flags(l)) } }
    }
}


#[path = "l1map.rs"]
mod l1map;

/// Layout stand-in for the 20-byte key (compared with memcmp of length 20 at row offset 0).
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub struct K(pub [u8; 20]);

/// Layout stand-in for the 12-byte value. The first word is a niche (0x3da86b0 tests it for zero as the end of
/// iteration); the #115 caller at 0x3c35f8b compares it signed, then two unsigned u32.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub struct V {
    pub a: std::num::NonZeroI32,
    pub b: u32,
    pub c: u32,
}
