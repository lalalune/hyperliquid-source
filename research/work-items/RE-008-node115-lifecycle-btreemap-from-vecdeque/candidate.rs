// SPDX-License-Identifier: MIT
//! RE-008 node #115: BTreeMap<K, V>::from_iter(VecDeque<(K, V)>) monomorph at 0x387d5c0, called once
//! from c_staking_validator_lifecycle (0x3c3eddf).
//!
//! K and V come from the upstream bridge crate (layout-equivalent stand-ins inferred from #115 machine
//! code; the original node types are unknown). The body is the unmodified rustc 1.95.0 alloc generic,
//! emitted out of line by ThinLTO with 16 codegen units. driftsort_main is not instantiated here: it is
//! reused from the upstream crate and therefore called through the GOT, as in #115.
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

use bridge::{K, V};
/// Exported user; with codegen-units=16 the from_iter monomorph stays a separate function.
#[unsafe(no_mangle)]
pub fn convert(d: std::collections::VecDeque<(K, V)>) -> std::collections::BTreeMap<K, V> {
    d.into_iter().collect()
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
