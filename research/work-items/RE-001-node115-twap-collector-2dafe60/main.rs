// MIT. Compile-only allocator from RE-001-node115-oracle-row-cleanup.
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
use rows::{Hybrid, Key, Value};
#[unsafe(no_mangle)]
pub fn collect(rows: Vec<(Key, Value)>) -> Hybrid<Key, Value> {
    Hybrid::consume(rows)
}

#[unsafe(no_mangle)]
pub fn retain() {
    std::hint::black_box(Hybrid::<Key, Value>::dedup_only as *const ());
    std::hint::black_box(std::ptr::drop_in_place::<Vec<(Key, Value)>> as *const ());
    std::hint::black_box(
        std::ptr::drop_in_place::<std::collections::VecDeque<(Key, Value)>> as *const (),
    );
    std::hint::black_box(std::ptr::drop_in_place::<Hybrid<Key, Value>> as *const ());
    std::hint::black_box(
        std::ptr::drop_in_place::<std::collections::BTreeMap<Key, Value>> as *const (),
    );
    std::hint::black_box(
        std::ptr::drop_in_place::<std::collections::btree_map::IntoIter<Key, Value>> as *const (),
    );
}
