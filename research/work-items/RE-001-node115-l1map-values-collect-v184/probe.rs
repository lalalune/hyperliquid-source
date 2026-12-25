// MIT. RE-001 node 115: Vec<u64>::from_iter over L1Map<Address, V>::iter() values mapped through an
// out-of-crate function (node 0x5b89cf0 and 0x23659e0). See README.md. The jem module is the allocator
// stand-in of RE-001-node115-l1map-demote-collect-ssov2. Address and V184 are layout stand-ins defined in
// callee.rs with the stand-in callee g (node GOT slot 0x64e5070 -> 0x44ab020).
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
use callee::{A20, Address, B24, V184};

/// The node iterator is 0x58 bytes: the 0x48-byte L1Map Iter, then the two captured references
/// (caller 0x2c32960 passes rsp+0xd0 and rsp+0xb8). Rows are 0xd0 bytes, the value at +0x18.
#[unsafe(no_mangle)]
pub fn values_collect(m: &L1Map<Address, V184>, a: &A20, b: &B24) -> Vec<u64> {
    m.iter().map(|(_, v)| v).map(|v| callee::g(v, *a, *b)).collect()
}

pub fn keep() -> usize {
    std::hint::black_box(values_collect as *const () as usize)
}
