// MIT. Allocator declarations adapted from RE-008-node115-l1map-entry-layouts/candidate.rs.
#![allow(dead_code)]
#[cfg(not(test))]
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
        if layout.align() <= 16 && layout.align() <= layout.size() {
            0
        } else {
            layout.align().trailing_zeros() as i32
        }
    }
    unsafe impl GlobalAlloc for Jemalloc {
        unsafe fn alloc(&self, l: Layout) -> *mut u8 {
            let f = flags(l);
            if f == 0 {
                unsafe { _rjem_malloc(l.size()) }
            } else {
                unsafe { _rjem_mallocx(l.size(), f) }
            }
        }
        unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
            unsafe { _rjem_sdallocx(p, l.size(), flags(l)) }
        }
    }
}

#[path = "../RE-007-risk-oracle-tree-search/search.rs"]
mod keys;
#[path = "../../../src/node115-base/src/l1_map.rs"]
mod l1_map;
use keys::ReferenceOracleKey as Key;
use l1_map::L1Map;
type Inner = L1Map<[u8; 20], [u64; 3]>;
#[repr(C)]
pub struct Value(Inner, [u64; 3]);
type Row = (Key, Value);
fn keep<T: ?Sized>() {
    std::hint::black_box(std::ptr::drop_in_place::<T> as unsafe fn(*mut T));
}
#[unsafe(no_mangle)]
pub fn drive() {
    keep::<[Row]>();
}
type Drain = std::collections::btree_map::IntoIter<[u8; 20], [u64; 3]>;
#[unsafe(no_mangle)]
pub fn step(i: &mut Drain) -> Option<([u8; 20], [u64; 3])> {
    i.next()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn row_geometry() {
        assert_eq!(size_of::<Key>(), 16);
        assert_eq!(size_of::<Value>(), 56);
        assert_eq!(size_of::<Row>(), 72);
        assert_eq!(std::mem::offset_of!(Row, 1), 16);
        assert_eq!(std::mem::offset_of!(Value, 0), 0);
        assert_eq!(size_of::<([u8; 20], [u64; 3])>(), 48);
    }

    #[test]
    fn empty_ring_and_tree() {
        let mut batch: Vec<Row> = Vec::new();
        for n in [0u8, 1, 65] {
            let mut map = Inner::new();
            for b in 0..n {
                map.insert([b; 20], [0; 3]);
            }
            assert_eq!(map.is_large(), n == 65);
            batch.push((
                Key::Perp(n as usize, keys::OracleKind::Spot),
                Value(map, [0; 3]),
            ));
        }
        drop(batch);
        drop(Vec::<Row>::new());
    }
}
