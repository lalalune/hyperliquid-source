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
pub struct Owned(std::mem::ManuallyDrop<std::io::Error>);
impl Drop for Owned {
    fn drop(&mut self) {
        unsafe { dispose(std::mem::ManuallyDrop::take(&mut self.0)) }
    }
}
#[inline(never)]
fn dispose(p: std::io::Error) {
    drop(p)
}
#[repr(C, u64)]
pub enum Nested {
    Text(Box<str>),
    Other(Owned),
    Empty([usize; 4]),
}
use std::mem::{ManuallyDrop as M, MaybeUninit as U};
#[repr(C)]
pub struct Prefix(U<Box<Nested>>, [usize; 2], usize);
#[inline(never)]
unsafe fn good(p: *mut Prefix) {
    extern "Rust" {
        fn release(p: *mut Prefix);
    }
    release(p)
}
#[no_mangle]
pub unsafe fn first(p: &mut Prefix) {
    if p.2 == 1 << 63 {
        p.0.assume_init_drop()
    } else {
        good(p)
    }
}
#[repr(C)]
pub struct Suffix(U<Box<Nested>>, [usize; 3], M<Inner>);
#[repr(C)]
pub struct Inner(usize);
impl Drop for Inner {
    #[inline(never)]
    fn drop(&mut self) {
        extern "Rust" {
            fn cleanup(p: *mut Inner);
        }
        unsafe { cleanup(self) }
    }
}
#[no_mangle]
pub unsafe fn second(p: &mut Suffix) {
    if p.2 .0 == 1 << 63 {
        p.0.assume_init_drop()
    } else {
        M::drop(&mut p.2)
    }
}
