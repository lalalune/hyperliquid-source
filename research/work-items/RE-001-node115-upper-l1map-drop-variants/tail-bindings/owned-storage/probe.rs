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

use std::ptr::NonNull;
#[repr(C)]
pub struct Storage<const N: usize> {
    ptr: NonNull<[u8; N]>,
    #[cfg(not(swap))]
    len: usize,
    cap: usize,
    #[cfg(swap)]
    len: usize,
    extra: usize,
}
impl<const N: usize> Drop for Storage<N> {
    fn drop(&mut self) {
        // SAFETY: the private fields must be the unique raw parts of a live Vec.
        // This codegen-only probe constructs no instances.
        unsafe { drop(Vec::from_raw_parts(self.ptr.as_ptr(), self.len, self.cap)) }
    }
}
#[repr(C)]
pub struct Twins(Option<Storage<16>>, Option<Storage<16>>);
#[repr(C)]
pub struct Triple(
    Option<Storage<8>>,
    [usize; 4],
    Option<Storage<112>>,
    Option<Storage<112>>,
);
#[cfg(ordinary)]
#[repr(C)]
pub struct Mixed(Vec<u8>, [usize; 6], Storage<32>);
#[cfg(not(ordinary))]
#[repr(C)]
pub struct Mixed(Vec<u8>, [usize; 6], std::mem::ManuallyDrop<Storage<32>>);
#[cfg(not(ordinary))]
impl Drop for Mixed {
    fn drop(&mut self) {
        // SAFETY: only this destructor releases the ManuallyDrop field.
        unsafe { std::mem::ManuallyDrop::drop(&mut self.2) }
    }
}
fn root<T>() {
    black_box(drop_in_place::<T> as unsafe fn(*mut _));
}
#[no_mangle]
pub fn probes() {
    root::<Twins>();
    root::<Triple>();
    root::<Mixed>();
}
