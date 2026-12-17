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
#[repr(u8)]
pub enum Bytes {
    A,
    B,
    C,
    D,
    E,
    F,
    G,
    H,
    I,
    J,
    K(Box<[u8]>),
}
#[repr(u32)]
pub enum Data {
    A,
    B,
    C(Vec<[u8; 32]>),
}
#[repr(C)]
pub struct Offset([u64; 4], Vec<u64>);

const _: () = {
    assert!(std::mem::size_of::<Offset>() == 56);
    assert!(std::mem::align_of::<Offset>() == 8);
    assert!(std::mem::offset_of!(Offset, 1) == 32);
};

fn root<T>() {
    black_box(drop_in_place::<T> as unsafe fn(*mut _));
}
#[no_mangle]
pub fn probes() {
    root::<Bytes>();
    root::<Data>();
    root::<Offset>();
}
