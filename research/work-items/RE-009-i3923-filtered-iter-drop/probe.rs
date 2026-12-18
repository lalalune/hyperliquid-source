#[cfg(not(test))]
mod allocator {
    use std::alloc::{GlobalAlloc, Layout};
    struct SizedAlloc;
    extern "C" {
        fn _rjem_mallocx(size: usize, flags: i32) -> *mut u8;
        fn _rjem_sdallocx(ptr: *mut u8, size: usize, flags: i32);
    }
    unsafe impl GlobalAlloc for SizedAlloc {
        unsafe fn alloc(&self, l: Layout) -> *mut u8 {
            _rjem_mallocx(
                l.size(),
                if l.align() <= 16 && l.size() >= l.align() {
                    0
                } else {
                    l.align().trailing_zeros() as i32
                },
            )
        }
        unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
            _rjem_sdallocx(
                p,
                l.size(),
                if l.align() <= 16 && l.size() >= l.align() {
                    0
                } else {
                    l.align().trailing_zeros() as i32
                },
            )
        }
    }
    #[global_allocator]
    static A: SizedAlloc = SizedAlloc;
}
use std::collections::{btree_map, vec_deque};
type K = [u8; 20];
#[repr(C)]
pub struct Record([usize; 4], Vec<u8>, [usize; 11]);
#[repr(C)]
pub struct V(Vec<Record>, [usize; 11]);
pub enum Stream {
    Ring(vec_deque::IntoIter<(K, V)>),
    Tree(btree_map::IntoIter<K, V>),
}
#[no_mangle]
pub unsafe fn first(p: *mut Stream) {
    std::ptr::drop_in_place(p)
}
#[no_mangle]
pub unsafe fn tree(p: *mut btree_map::IntoIter<K, V>) {
    std::ptr::drop_in_place(p)
}
