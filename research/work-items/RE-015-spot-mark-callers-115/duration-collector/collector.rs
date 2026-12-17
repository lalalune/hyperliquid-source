// MIT. Object-only allocator ABI probe. Never link against an unrelated malloc.
#[derive(PartialEq, Eq, PartialOrd, Ord)]
pub enum Kind {
    Spot,
    Mark,
    External,
}
#[derive(PartialEq, Eq, PartialOrd, Ord)]
pub enum Scalar {
    Usdt,
    Native,
}
#[derive(PartialEq, Eq, PartialOrd, Ord)]
pub enum Key {
    Scalar(Scalar),
    Pair(u64, Kind),
}
#[no_mangle]
pub fn collect_rows(
    q: std::collections::vec_deque::IntoIter<(Key, [u64; 4])>,
) -> Vec<(Key, [u64; 4])> {
    q.collect()
}
use std::alloc::{GlobalAlloc, Layout};
struct A;
extern "C" {
    fn malloc(n: usize) -> *mut u8;
    fn sdallocx(p: *mut u8, n: usize, f: i32);
}
unsafe impl GlobalAlloc for A {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        if l.align() <= 8 {
            malloc(l.size())
        } else {
            std::alloc::System.alloc(l)
        }
    }
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        if l.align() <= 8 {
            sdallocx(p, l.size(), 0)
        } else {
            std::alloc::System.dealloc(p, l)
        }
    }
}
#[global_allocator]
static AL: A = A;
