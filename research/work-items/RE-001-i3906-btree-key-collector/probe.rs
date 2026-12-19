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
use std::collections::btree_map;
type Key = [u8; 20];
#[inline(never)]
fn gather(s: btree_map::Keys<'_, Key, ()>) -> Vec<&Key> {
    s.collect()
}
#[no_mangle]
pub fn take_key<'a>(i: &mut btree_map::Keys<'a, Key, ()>) -> Option<&'a Key> {
    i.next()
}
#[no_mangle]
pub fn collection() -> for<'a> fn(btree_map::Keys<'a, Key, ()>) -> Vec<&'a Key> {
    gather
}
#[no_mangle]
pub fn pairs<'a>() -> fn(&mut btree_map::Iter<'a, Key, ()>) -> Option<(&'a Key, &'a ())> {
    Iterator::next
}
