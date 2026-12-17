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
pub fn g_u32_u8_a(m: &mut L1Map<u32, E3>, k: &u32, v: &E3) {
    *m.entry(k.clone()).or_insert(v.clone()) = v.clone();
}

#[unsafe(no_mangle)]
pub fn g_u32_u8_b(m: &mut L1Map<u32, E3>, k: &u32, v: &E3) -> usize {
    let _ = m.entry(k.clone()).or_insert(v.clone());
    m.len()
}

#[unsafe(no_mangle)]
pub fn g_u64_q8_a(m: &mut L1Map<u64, W>, k: &u64, v: &W) {
    *m.entry(k.clone()).or_insert(v.clone()) = v.clone();
}

#[unsafe(no_mangle)]
pub fn g_u64_q8_b(m: &mut L1Map<u64, W>, k: &u64, v: &W) -> usize {
    let _ = m.entry(k.clone()).or_insert(v.clone());
    m.len()
}

#[derive(Clone)]
pub struct N72(pub L1Map<u64, (String, [u64; 8])>, pub [u64; 5]);

#[derive(Clone)]
pub struct N88(pub L1Map<u64, (String, [u64; 8])>, pub [u64; 7]);

#[derive(Clone)]
pub struct N40(pub L1Map<u64, (String, [u64; 8])>, pub u64);

#[unsafe(no_mangle)]
pub fn g_u64_n72_a(m: &mut L1Map<u64, N72>, k: &u64, v: &N72) {
    *m.entry(k.clone()).or_insert(v.clone()) = v.clone();
}

#[unsafe(no_mangle)]
pub fn g_u64_n72_b(m: &mut L1Map<u64, N72>, k: &u64, v: &N72) -> usize {
    let _ = m.entry(k.clone()).or_insert(v.clone());
    m.len()
}

#[unsafe(no_mangle)]
pub fn g_u64_n88_a(m: &mut L1Map<u64, N88>, k: &u64, v: &N88) {
    *m.entry(k.clone()).or_insert(v.clone()) = v.clone();
}

#[unsafe(no_mangle)]
pub fn g_u64_n88_b(m: &mut L1Map<u64, N88>, k: &u64, v: &N88) -> usize {
    let _ = m.entry(k.clone()).or_insert(v.clone());
    m.len()
}

#[unsafe(no_mangle)]
pub fn g_u64_n40_a(m: &mut L1Map<u64, N40>, k: &u64, v: &N40) {
    *m.entry(k.clone()).or_insert(v.clone()) = v.clone();
}

#[unsafe(no_mangle)]
pub fn g_u64_n40_b(m: &mut L1Map<u64, N40>, k: &u64, v: &N40) -> usize {
    let _ = m.entry(k.clone()).or_insert(v.clone());
    m.len()
}

#[unsafe(no_mangle)]
pub fn g_p20_l_a(m: &mut L1Map<[u8; 20], L1Map<u64, (String, [u64; 8])>>, k: &[u8; 20], v: &L1Map<u64, (String, [u64; 8])>) {
    *m.entry(k.clone()).or_insert(v.clone()) = v.clone();
}

#[unsafe(no_mangle)]
pub fn g_p20_l_b(m: &mut L1Map<[u8; 20], L1Map<u64, (String, [u64; 8])>>, k: &[u8; 20], v: &L1Map<u64, (String, [u64; 8])>) -> usize {
    let _ = m.entry(k.clone()).or_insert(v.clone());
    m.len()
}

#[unsafe(no_mangle)]
pub fn g_i32_q2_a(m: &mut L1Map<std::num::NonZeroI32, [u64; 2]>, k: &std::num::NonZeroI32, v: &[u64; 2]) {
    *m.entry(k.clone()).or_insert(v.clone()) = v.clone();
}

#[unsafe(no_mangle)]
pub fn g_i32_q2_b(m: &mut L1Map<std::num::NonZeroI32, [u64; 2]>, k: &std::num::NonZeroI32, v: &[u64; 2]) -> usize {
    let _ = m.entry(k.clone()).or_insert(v.clone());
    m.len()
}

#[unsafe(no_mangle)]
pub fn g_i32_u64_a(m: &mut L1Map<std::num::NonZeroI32, u64>, k: &std::num::NonZeroI32, v: &u64) {
    *m.entry(k.clone()).or_insert(v.clone()) = v.clone();
}

#[unsafe(no_mangle)]
pub fn g_i32_u64_b(m: &mut L1Map<std::num::NonZeroI32, u64>, k: &std::num::NonZeroI32, v: &u64) -> usize {
    let _ = m.entry(k.clone()).or_insert(v.clone());
    m.len()
}

use bridge::{SS16, SS17};

#[unsafe(no_mangle)]
pub fn g_p20_ss17_a(m: &mut L1Map<[u8; 20], SS17>, k: &[u8; 20], v: &SS17) {
    *m.entry(k.clone()).or_insert(v.clone()) = v.clone();
}

#[unsafe(no_mangle)]
pub fn g_p20_ss17_b(m: &mut L1Map<[u8; 20], SS17>, k: &[u8; 20], v: &SS17) -> usize {
    let _ = m.entry(k.clone()).or_insert(v.clone());
    m.len()
}

#[unsafe(no_mangle)]
pub fn g_p20_ss16_a(m: &mut L1Map<[u8; 20], SS16>, k: &[u8; 20], v: &SS16) {
    *m.entry(k.clone()).or_insert(v.clone()) = v.clone();
}

#[unsafe(no_mangle)]
pub fn g_p20_ss16_b(m: &mut L1Map<[u8; 20], SS16>, k: &[u8; 20], v: &SS16) -> usize {
    let _ = m.entry(k.clone()).or_insert(v.clone());
    m.len()
}

use bridge::SSOV2;

#[unsafe(no_mangle)]
pub fn g_u64_ssov2_a(m: &mut L1Map<u64, SSOV2>, k: &u64, v: &SSOV2) {
    *m.entry(k.clone()).or_insert(v.clone()) = v.clone();
}

#[unsafe(no_mangle)]
pub fn g_u64_ssov2_b(m: &mut L1Map<u64, SSOV2>, k: &u64, v: &SSOV2) -> usize {
    let _ = m.entry(k.clone()).or_insert(v.clone());
    m.len()
}

#[derive(Clone)]
pub struct LB(pub L1Map<u64, [u64; 3]>, pub std::collections::BTreeMap<u64, u64>);

#[unsafe(no_mangle)]
pub fn g_u64_lb_a(m: &mut L1Map<u64, LB>, k: &u64, v: &LB) {
    *m.entry(k.clone()).or_insert(v.clone()) = v.clone();
}

#[unsafe(no_mangle)]
pub fn g_u64_lb_b(m: &mut L1Map<u64, LB>, k: &u64, v: &LB) -> usize {
    let _ = m.entry(k.clone()).or_insert(v.clone());
    m.len()
}

#[derive(Clone)]
pub struct MM(pub L1Map<u64, u64>, pub L1Map<u64, [u64; 4]>, pub [u64; 12]);

#[unsafe(no_mangle)]
pub fn g_u64_mm_a(m: &mut L1Map<u64, MM>, k: &u64, v: &MM) {
    *m.entry(k.clone()).or_insert(v.clone()) = v.clone();
}

#[unsafe(no_mangle)]
pub fn g_u64_mm_b(m: &mut L1Map<u64, MM>, k: &u64, v: &MM) -> usize {
    let _ = m.entry(k.clone()).or_insert(v.clone());
    m.len()
}

#[derive(Clone)]
pub struct M1(pub L1Map<u64, [u64; 8]>, pub u64);

#[derive(Clone)]
pub struct M2(pub M1, pub L1Map<u64, [u64; 2]>, pub [u64; 6]);

#[unsafe(no_mangle)]
pub fn g_p20_m2_a(m: &mut L1Map<[u8; 20], M2>, k: &[u8; 20], v: &M2) {
    *m.entry(k.clone()).or_insert(v.clone()) = v.clone();
}

#[unsafe(no_mangle)]
pub fn g_p20_m2_b(m: &mut L1Map<[u8; 20], M2>, k: &[u8; 20], v: &M2) -> usize {
    let _ = m.entry(k.clone()).or_insert(v.clone());
    m.len()
}

#[unsafe(no_mangle)]
pub fn g_ipp_u64_a(m: &mut L1Map<(std::net::IpAddr, u16), u64>, k: &(std::net::IpAddr, u16), v: &u64) {
    *m.entry(k.clone()).or_insert(v.clone()) = v.clone();
}

#[unsafe(no_mangle)]
pub fn g_ipp_u64_b(m: &mut L1Map<(std::net::IpAddr, u16), u64>, k: &(std::net::IpAddr, u16), v: &u64) -> usize {
    let _ = m.entry(k.clone()).or_insert(v.clone());
    m.len()
}

#[unsafe(no_mangle)]
pub fn g_ip4_q2_a(m: &mut L1Map<std::net::Ipv4Addr, [u64; 2]>, k: &std::net::Ipv4Addr, v: &[u64; 2]) {
    *m.entry(k.clone()).or_insert(v.clone()) = v.clone();
}

#[unsafe(no_mangle)]
pub fn g_ip4_q2_b(m: &mut L1Map<std::net::Ipv4Addr, [u64; 2]>, k: &std::net::Ipv4Addr, v: &[u64; 2]) -> usize {
    let _ = m.entry(k.clone()).or_insert(v.clone());
    m.len()
}

/// Links the upstream crate (bridge.rs), whose driftsort_main the downstream BTreeMap::from_iter reuses.
pub use bridge::up;

use bridge::{W, E3};
