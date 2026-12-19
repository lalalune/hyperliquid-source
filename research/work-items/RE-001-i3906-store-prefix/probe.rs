#[cfg(not(test))]
mod allocator {
    use std::alloc::{GlobalAlloc, Layout};
    struct SizedAlloc;
    extern "C" {
        fn _rjem_mallocx(size: usize, flags: i32) -> *mut u8;
        fn _rjem_malloc(size: usize) -> *mut u8;
        fn _rjem_sdallocx(ptr: *mut u8, size: usize, flags: i32);
    }
    unsafe impl GlobalAlloc for SizedAlloc {
        #[inline]
        unsafe fn alloc(&self, l: Layout) -> *mut u8 {
            std::hint::assert_unchecked(l.size() != 0);
            if l.align() <= 16 && l.align() <= l.size() {
                _rjem_malloc(l.size())
            } else {
                _rjem_mallocx(l.size(), l.align().trailing_zeros() as i32)
            }
        }
        unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
            _rjem_sdallocx(
                p,
                l.size(),
                if l.align() <= 16 && l.align() <= l.size() {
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

use std::collections::{BTreeMap, VecDeque};
pub enum Store<K> {
    Small(VecDeque<(K, ())>),
    Large(BTreeMap<K, ()>),
}
#[repr(C)]
pub struct Pair([u64; 8], Store<[u8; 32]>, Store<[u8; 20]>, [u64; 4]);
#[no_mangle]
pub unsafe fn first(p: &mut Pair) {
    std::ptr::drop_in_place(p)
}
#[no_mangle]
pub unsafe fn other20(p: &mut std::collections::btree_map::IntoIter<[u8; 20], ()>) {
    std::ptr::drop_in_place(p)
}
#[no_mangle]
pub unsafe fn other32(p: &mut std::collections::btree_map::IntoIter<[u8; 32], ()>) {
    std::ptr::drop_in_place(p)
}
const _: [(); 160] = [(); std::mem::size_of::<Pair>()];
