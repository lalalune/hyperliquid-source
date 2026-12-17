// MIT. RE-008 node 115 global L1Map<K, V>::entry layouts (users in the crate root). See README.md.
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
use l1map::L1Map;

#[unsafe(no_mangle)]
pub fn g_p20_q4_a(m: &mut L1Map<([u8; 20], u64), [u64; 4]>, k: &([u8; 20], u64), v: &[u64; 4]) {
    *m.entry(k.clone()).or_insert(v.clone()) = v.clone();
}

#[unsafe(no_mangle)]
pub fn g_p20_q4_b(m: &mut L1Map<([u8; 20], u64), [u64; 4]>, k: &([u8; 20], u64), v: &[u64; 4]) -> usize {
    let _ = m.entry(k.clone()).or_insert(v.clone());
    m.len()
}

#[unsafe(no_mangle)]
pub fn g_u32_u8_a(m: &mut L1Map<u32, u8>, k: &u32, v: &u8) {
    *m.entry(k.clone()).or_insert(v.clone()) = v.clone();
}

#[unsafe(no_mangle)]
pub fn g_u32_u8_b(m: &mut L1Map<u32, u8>, k: &u32, v: &u8) -> usize {
    let _ = m.entry(k.clone()).or_insert(v.clone());
    m.len()
}

#[unsafe(no_mangle)]
pub fn g_u64_q8_a(m: &mut L1Map<u64, [u64; 8]>, k: &u64, v: &[u64; 8]) {
    *m.entry(k.clone()).or_insert(v.clone()) = v.clone();
}

#[unsafe(no_mangle)]
pub fn g_u64_q8_b(m: &mut L1Map<u64, [u64; 8]>, k: &u64, v: &[u64; 8]) -> usize {
    let _ = m.entry(k.clone()).or_insert(v.clone());
    m.len()
}

/// Links the upstream crate (bridge.rs), whose driftsort_main the downstream BTreeMap::from_iter reuses.
pub use bridge::up;
