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

use std::sync::Arc;
#[repr(C)]
pub struct Data<const N: usize>(std::mem::ManuallyDrop<Vec<u8>>, [u64; N]);
impl<const N: usize> Drop for Data<N> {
    #[inline(never)]
    fn drop(&mut self) {
        unsafe { std::mem::ManuallyDrop::drop(&mut self.0) }
    }
}
#[repr(C)]
pub struct Shared(u8, Data<61>);
#[no_mangle]
pub fn first(x: Arc<Data<363>>) {
    drop(x)
}
#[no_mangle]
pub fn second(x: Arc<Shared>) {
    drop(x)
}
