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

use std::{
    collections::{btree_map::IntoIter, BTreeMap, VecDeque},
    hint::black_box,
    ptr::drop_in_place,
};
pub enum Map<K, V> {
    Small(VecDeque<(K, V)>),
    Large(BTreeMap<K, V>),
}
#[repr(C)]
pub struct Data<K, V, const N: usize>(Map<K, V>, [u64; N]);
type User = [u8; 8];
fn retain<Row, K, V>() {
    black_box([
        drop_in_place::<[Row]> as *const (),
        drop_in_place::<std::vec::IntoIter<Row>> as *const (),
        drop_in_place::<Vec<Row>> as *const (),
        std::mem::drop::<Vec<Row>> as *const (),
        drop_in_place::<Row> as *const (),
        drop_in_place::<IntoIter<K, V>> as *const (),
    ]);
}

fn main() {
    retain::<(User, Map<u64, [u64; 3]>), u64, [u64; 3]>();
}
