#![allow(dead_code)]

use std::alloc::{GlobalAlloc, Layout};

unsafe extern "C" {
    fn _rjem_mallocx(size: usize, flags: i32) -> *mut u8;
    fn _rjem_sdallocx(ptr: *mut u8, size: usize, flags: i32);
    fn _rjem_rallocx(ptr: *mut u8, size: usize, flags: i32) -> *mut u8;
}

struct Jemalloc;

#[global_allocator]
static ALLOC: Jemalloc = Jemalloc;

unsafe impl GlobalAlloc for Jemalloc {
    #[inline]
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        unsafe { _rjem_mallocx(layout.size(), 0) }
    }

    #[inline]
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        let flags = if layout.align() <= 8 && layout.align() <= layout.size() {
            0
        } else {
            layout.align().trailing_zeros() as i32
        };
        unsafe { _rjem_sdallocx(ptr, layout.size(), flags) }
    }

    #[inline]
    unsafe fn realloc(&self, ptr: *mut u8, _layout: Layout, new_size: usize) -> *mut u8 {
        unsafe { _rjem_rallocx(ptr, new_size, 0) }
    }
}

mod a {
    use std::collections::btree_map;
    use types::{DeployerInfo, L1Map, Time12A4, Tracker, Val, ext_insert};

    #[inline(never)]
    fn map_insert(
        m: &mut L1Map<[u8; 20], DeployerInfo>,
        mut k: [u8; 20],
        v: DeployerInfo,
    ) -> Option<DeployerInfo> {
        k[0] ^= 1;
        ext_insert(m, k, v)
    }

    #[inline(never)]
    #[unsafe(no_mangle)]
    pub fn register_deployer(
        deployer: &[u8; 20],
        time: &Time12A4,
        name: String,
        tracker: &mut Tracker,
    ) {
        let info = DeployerInfo {
            last_time: *time,
            num_deployed: 0,
            name,
            active: true,
            outcomes: L1Map::new(),
        };
        if let Some(_old) = map_insert(&mut tracker.deployers, *deployer, info) {}
    }

    #[inline(never)]
    pub fn ki1(x: btree_map::IntoIter<u8, Val>, a: u64) -> u64 {
        drop(x);
        a.wrapping_add(1)
    }
}

fn main() {
    std::hint::black_box((a::register_deployer as *const (), a::ki1 as *const ()));
}
