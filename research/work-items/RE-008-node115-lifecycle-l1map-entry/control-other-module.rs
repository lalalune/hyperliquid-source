// MIT. Negative control: same L1Map source, users in the crate root (another codegen unit).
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

/// Layout stand-in for the 20-byte key (compared with memcmp of length 20 at row offset 0).
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub struct K(pub [u8; 20]);

/// Layout stand-in for the 12-byte value (the #115 caller at 0x3c35f8b compares a signed then two unsigned u32).
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub struct V {
    pub a: i32,
    pub b: u32,
    pub c: u32,
}


#[unsafe(no_mangle)]
pub fn upd(m: &mut L1Map<K, V>, k: K, v: V) {
    let e = m.entry(k).or_insert(v);
    if v > *e {
        *e = v;
    }
}

#[unsafe(no_mangle)]
pub fn upd2(m: &mut L1Map<K, V>, k: K, v: V) -> u32 {
    m.entry(k).or_insert(v).b
}

#[unsafe(no_mangle)]
pub fn upd3(m: &mut L1Map<K, V>, k: K, v: V) {
    *m.entry(k).or_insert(v) = v;
}
