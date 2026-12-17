use std::alloc::{GlobalAlloc, Layout};
use std::hint::black_box;
use std::ptr::drop_in_place;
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

use std::borrow::Cow;
use std::collections::VecDeque;

#[repr(C)]
pub struct Pair<const A: usize, T, const B: usize, U>([u64; A], T, [u64; B], U);
type V<const N: usize> = Vec<[u8; N]>;
type O<const N: usize> = Option<V<N>>;

fn root<T>() {
    black_box(drop_in_place::<T> as unsafe fn(*mut _));
}

#[no_mangle]
pub fn probes() {
    root::<Pair<0, V<1>, 0, V<24>>>();
    root::<Pair<0, V<32>, 0, V<8>>>();
    root::<Pair<0, V<72>, 0, V<1>>>();
    root::<Pair<1, V<1>, 0, V<16>>>();
    root::<Pair<4, O<1>, 0, O<1>>>();
    root::<Pair<13, O<8>, 16, O<8>>>();
    alternatives::<0, 0>();
    alternatives::<0, 2>();
    alternatives::<2, 10>();
}

fn alternatives<const A: usize, const B: usize>() {
    root::<Pair<A, V<1>, B, Option<VecDeque<[u8; 1]>>>>();
    root::<Pair<A, V<1>, B, Cow<'static, [[u8; 1]]>>>();
}
