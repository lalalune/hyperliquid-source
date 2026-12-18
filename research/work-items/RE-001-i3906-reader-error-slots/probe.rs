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
use std::mem::ManuallyDrop as M;
#[repr(C)]
pub struct Good<const N: usize>(u32);
extern "Rust" {
    fn cleanup(p: *mut u32, n: usize);
}
impl<const N: usize> Drop for Good<N> {
    #[inline(never)]
    fn drop(&mut self) {
        unsafe { cleanup(&mut self.0, N) }
    }
}
#[repr(C)]
pub struct Record<const N: usize, const L: usize>(
    std::mem::MaybeUninit<Box<Nested>>,
    [usize; L],
    M<Good<N>>,
);
unsafe fn release<const N: usize, const L: usize>(p: &mut Record<N, L>) {
    if p.2 .0 == 2 {
        p.0.assume_init_drop()
    } else {
        M::drop(&mut p.2)
    }
}
#[no_mangle]
pub unsafe fn first(p: &mut Record<24, 2>) {
    release(p)
}
#[no_mangle]
pub unsafe fn second(p: &mut Record<8, 0>) {
    release(p)
}
#[repr(C)]
pub struct Third(u32, std::mem::MaybeUninit<Box<Nested>>, M<Good<16>>);
#[no_mangle]
pub unsafe fn third(p: &mut Third) {
    if p.0 == 2 {
        p.1.assume_init_drop()
    } else {
        M::drop(&mut p.2)
    }
}
