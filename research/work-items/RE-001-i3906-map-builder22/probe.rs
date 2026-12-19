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
type Key = [u8; 20];
type Value = [u8; 2];
type Row = (Key, Value);
pub struct Input(pub [usize; 6]);
pub enum ResultMap {
    Ring(VecDeque<Row>),
    Tree(BTreeMap<Key, Value>),
}
#[inline(never)]
pub fn gather(dst: &mut Vec<Row>, input: &mut Input) {
    extern "Rust" {
        fn extend_rows(dst: &mut Vec<Row>, input: &mut Input);
    }
    unsafe { extend_rows(dst, input) }
}
#[inline(never)]
pub fn normalize(input: Input) -> ResultMap {
    let mut vec = Vec::new();
    gather(&mut vec, &mut { input });
    let mut v = vec;
    order::order(&mut v);
    v.dedup_by(|a, b| {
        if a.0 == b.0 {
            std::mem::swap(a, b);
            true
        } else {
            false
        }
    });
    finish(v)
}
#[inline]
fn finish(v: Vec<Row>) -> ResultMap {
    if v.len() > 64 {
        ResultMap::Tree(v.into_iter().collect())
    } else {
        let mut q = VecDeque::from(v);
        q.shrink_to_fit();
        ResultMap::Ring(q)
    }
}
fn main() {
    std::hint::black_box(normalize as *const ());
}
