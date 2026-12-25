// MIT. RE-001 node 115: Vec<RawMarginTable>::from_iter over an L1Map<u32, MarginTable> iterator that keeps
// ids above 50 and stops at the first table the out-of-crate conversion rejects (node 0x5b81cc0 and 0x234eb30).
// See README.md. The jem module is the allocator stand-in of RE-001-node115-l1map-demote-collect-ssov2.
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


#[path = "../../../src/node115-base/src/l1_map.rs"]
mod l1map;
pub use l1map::L1Map;
use callee::{MarginTable, RawMarginTable};

/// The iterator is the bare 0x48-byte L1Map Iter (both closures capture nothing). Rows are 0x48 bytes:
/// a u32 id at +0 (compared with 50, unsigned) and the 64-byte table at +8.
#[unsafe(no_mangle)]
pub fn mw_a(m: &L1Map<u32, MarginTable>) -> Vec<RawMarginTable> {
    m.iter().filter(|(id, _)| **id > 50).map_while(|(_, t)| callee::to_raw(t)).collect()
}

pub fn keep() -> usize {
    std::hint::black_box(mw_a as *const () as usize)
}
