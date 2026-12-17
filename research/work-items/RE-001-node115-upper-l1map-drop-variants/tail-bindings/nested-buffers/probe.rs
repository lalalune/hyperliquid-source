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
use std::cell::UnsafeCell;
type V = Option<Vec<[u8; 32]>>;
#[repr(u32)]
pub enum Flag {
    A,
    B,
}
#[repr(C)]
pub struct Inner(Flag, [u64; 4], UnsafeCell<V>, [u64; 9]);
pub struct Pair(pub UnsafeCell<V>, pub Option<Inner>);
#[repr(C)]
pub struct Chain<T, const A: usize, const B: usize>(T, [u64; A], Pair, [u64; B], Pair);
// Reusing the very same type under Option changes the inlining decision.
#[cfg(shared)]
type Plain = Flag;
#[cfg(not(shared))]
type Plain = u32;

const _: () = {
    assert!(std::mem::size_of::<Inner>() == 136);
    assert!(std::mem::offset_of!(Inner, 2) == 40);
    assert!(std::mem::size_of::<Pair>() == 160);
    assert!(std::mem::offset_of!(Pair, 0) == 136);
    assert!(std::mem::offset_of!(Pair, 1) == 0);
    assert!(std::mem::offset_of!(Chain<Flag, 5, 16>, 2) == 48);
    assert!(std::mem::offset_of!(Chain<Flag, 5, 16>, 4) == 336);
    assert!(std::mem::offset_of!(Chain<Flag, 6, 17>, 2) == 56);
    assert!(std::mem::offset_of!(Chain<Flag, 6, 17>, 4) == 352);
};

fn root<T>() {
    black_box(drop_in_place::<T> as unsafe fn(*mut _));
}
#[no_mangle]
pub fn probes() {
    root::<Chain<Plain, 5, 16>>();
    root::<Option<Chain<Flag, 5, 16>>>();
    root::<Chain<Plain, 6, 17>>();
    root::<Option<Chain<Flag, 6, 17>>>();
}
