#[cfg(not(test))]
mod allocator {
    use std::alloc::{GlobalAlloc, Layout};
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
}
#[repr(C)]
pub struct A(
    usize,
    Vec<[u64; 2]>,
    Vec<[u64; 2]>,
    Vec<[u64; 2]>,
    usize,
    Vec<String>,
);
use std::mem::ManuallyDrop;
#[inline(never)]
unsafe fn elements<T>(v: &mut Vec<T>) {
    std::ptr::drop_in_place(v.as_mut_slice());
}
unsafe fn release<T>(v: &mut Vec<T>) {
    elements(v);
    drop(Vec::from_raw_parts(
        v.as_mut_ptr().cast::<ManuallyDrop<T>>(),
        0,
        v.capacity(),
    ))
}
#[no_mangle]
pub unsafe fn first(p: *mut Vec<A>) {
    release(&mut *p)
}
#[no_mangle]
pub static KEEP_A: unsafe fn(&mut Vec<A>) = elements::<A>;
