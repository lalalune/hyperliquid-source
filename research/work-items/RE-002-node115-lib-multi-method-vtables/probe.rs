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
                if l.align() <= 16 && l.align() <= l.size() {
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
use core::fmt::Write;
use core::hint::black_box;
#[no_mangle]
pub fn w_string() -> &'static mut dyn Write { black_box(Box::leak(Box::new(String::new()))) }
#[no_mangle]
pub fn d_ioerr() -> &'static dyn core::fmt::Debug { black_box(Box::leak(Box::new(std::io::Error::other("x")))) }
#[no_mangle]
pub fn p_ioerr() -> &'static dyn core::fmt::Display { black_box(Box::leak(Box::new(std::io::Error::other("x")))) }
