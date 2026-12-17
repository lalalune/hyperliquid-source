// SPDX-License-Identifier: MIT
//! RE-008 node #115: Vec<(K, V)>::from_iter(btree_map::IntoIter<K, V>) monomorph at 0x3db1470,
//! called from c_staking_validator_lifecycle (0x3c3e4f3) and from 0x3cdd700 (0x3cdd7ac).
//!
//! K and V are layout-equivalent stand-ins inferred from #115 machine code (20-byte align-1 key;
//! 88-byte value owning two byte buffers at +0x00 and +0x18, whose first capacity word carries the
//! Option niche). The original node types are unknown. The body is the unmodified rustc 1.95.0 alloc generic
//! SpecFromIterNested::from_iter (TrustedLen path), emitted out of line by ThinLTO.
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

/// 20-byte key (address-like), align 1.
pub type K = [u8; 20];

/// 88-byte value: two owned byte buffers, then 40 plain bytes.
pub struct V {
    pub a: String,
    pub b: String,
    pub rest: [u64; 5],
}

/// Exported user; with codegen-units=16 the from_iter monomorph stays a separate function.
#[unsafe(no_mangle)]
pub fn collect(it: std::collections::btree_map::IntoIter<K, V>) -> Vec<(K, V)> {
    it.collect()
}

/// Other users of RawVecInner::reserve keep do_reserve_and_handle generic over its layout arguments
/// (in #115 it is one shared function, 0x43bd910).
#[unsafe(no_mangle)]
pub fn other(v: &mut Vec<u64>, n: usize) {
    v.reserve(n)
}

#[unsafe(no_mangle)]
pub fn other2(v: &mut Vec<[u8; 3]>, n: usize) {
    v.reserve(n)
}
