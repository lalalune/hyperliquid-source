// MIT. RE-001 node 115 L1Map<u64, V>::entry demotion collect (Vec::from_iter of a BTreeMap IntoIter). See README.md.
// The jem module and the L1Map users follow RE-008-node115-l1map-entry-global-layouts/candidate.rs; co_a..co_d are
// company users of the same std generics (two more BTreeMap -> VecDeque collects, a Vec push and a Vec reserve).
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



#[derive(Clone)]
pub struct SSOV2(pub String, pub String, pub Option<String>, pub Vec<String>, pub [u64; 2]);
#[unsafe(no_mangle)]
pub fn g_ssov2_a(m: &mut L1Map<u64, SSOV2>, k: &u64, v: &SSOV2) {
    *m.entry(k.clone()).or_insert(v.clone()) = v.clone();
}
#[unsafe(no_mangle)]
pub fn g_ssov2_b(m: &mut L1Map<u64, SSOV2>, k: &u64, v: &SSOV2) -> usize {
    let _ = m.entry(k.clone()).or_insert(v.clone());
    m.len()
}

#[unsafe(no_mangle)]
pub fn co_a(m: std::collections::BTreeMap<u64, u32>) -> std::collections::VecDeque<(u64, u32)> { m.into_iter().collect() }
#[unsafe(no_mangle)]
pub fn co_b(m: std::collections::BTreeMap<u32, [u64; 5]>) -> std::collections::VecDeque<(u32, [u64; 5])> { m.into_iter().collect() }
#[unsafe(no_mangle)]
pub fn co_c(v: &mut Vec<u32>, x: u32) { v.push(x) }
#[unsafe(no_mangle)]
pub fn co_d(v: &mut Vec<[u8; 3]>, n: usize) { v.reserve(n) }
