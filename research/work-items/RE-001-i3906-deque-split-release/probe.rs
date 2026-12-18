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
use std::collections::VecDeque;
#[repr(C)]
pub struct A([u64; 3], String, String, [u64; 5]);
#[repr(C)]
pub struct B(u64, Option<Vec<[u64; 3]>>, u64);
use std::mem::ManuallyDrop;
#[inline(never)]
unsafe fn elements<T>(v: &mut VecDeque<T>) {
    let (a, b) = v.as_mut_slices();
    std::ptr::drop_in_place(a);
    std::ptr::drop_in_place(b);
}
unsafe fn release<T>(p: *mut VecDeque<T>) {
    elements(&mut *p);
    std::ptr::drop_in_place(p.cast::<VecDeque<ManuallyDrop<T>>>());
}
#[no_mangle]
pub unsafe fn first(p: *mut VecDeque<A>) {
    release(p)
}
#[no_mangle]
pub unsafe fn second(p: *mut VecDeque<B>) {
    release(p)
}
#[no_mangle]
pub static KEEP_A: unsafe fn(&mut VecDeque<A>) = elements::<A>;
#[no_mangle]
pub static KEEP_B: unsafe fn(&mut VecDeque<B>) = elements::<B>;
