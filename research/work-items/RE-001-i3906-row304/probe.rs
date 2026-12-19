#![allow(dead_code)]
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

use std::{collections::BTreeMap, hint::black_box, ptr::drop_in_place};
enum Code {
    Message(Box<str>),
    Io(std::io::Error),
    Syntax,
    Data,
    Eof,
}
struct Error(Box<(Code, usize, usize)>);
fn keep() {
    black_box(drop_in_place::<std::io::Error> as unsafe fn(_));
}

fn main() {
    keep();

    use std::collections::{btree_map, VecDeque};
    #[inline(never)]
    fn it_a<K, V>(it: btree_map::IntoIter<K, V>) {
        drop(it)
    }
    #[inline(never)]
    fn it_b<K, V>(it: btree_map::IntoIter<K, V>) {
        drop(it)
    }
    #[inline(never)]
    fn vd_a<T>(it: VecDeque<T>) {
        drop(it)
    }
    #[inline(never)]
    fn vd_b<T>(it: VecDeque<T>) {
        drop(it)
    }
    #[allow(dead_code)]
    enum L1Map<K, V> {
        Small(VecDeque<(K, V)>),
        Large(BTreeMap<K, V>),
    }
    fn sample<K, V>() {
        black_box([it_a::<K, V>, it_b::<K, V>]);
        black_box([vd_a::<(K, V)>, vd_b::<(K, V)>]);
        black_box(drop_in_place::<Result<L1Map<K, V>, Error>> as unsafe fn(_));
    }

    sample::<[u64; 5], [Vec<u64>; 11]>();
}
