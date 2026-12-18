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

#[cfg(plain)]
type Field = Vec<u8>;
#[cfg(text)]
type Field = Option<String>;
#[cfg(not(any(plain, text)))]
type Field = Option<Vec<u8>>;

#[repr(C)]
pub struct Single([u64; 2], Field, u8, u8, u8);

#[repr(C)]
pub struct Three([u64; 4], Vec<u8>, Vec<u8>, Field);

const _: () = {
    assert!(std::mem::size_of::<Single>() == 48);
    assert!(std::mem::align_of::<Single>() == 8);
    assert!(std::mem::offset_of!(Single, 1) == 16);
    assert!(std::mem::offset_of!(Single, 2) == 40);
    assert!(std::mem::offset_of!(Single, 3) == 41);
    assert!(std::mem::offset_of!(Single, 4) == 42);
    assert!(std::mem::offset_of!(Three, 3) == 80);
};
fn root<T>() {
    black_box(drop_in_place::<T> as unsafe fn(*mut _));
}
#[no_mangle]
pub fn probes() {
    root::<Single>();
    root::<Three>();
}
