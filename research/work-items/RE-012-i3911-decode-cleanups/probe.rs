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
pub struct Complex(pub Box<dyn Fn()>);
#[repr(u8)]
pub enum Err18 {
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
    K,
    L,
    M,
    N,
    O,
    Io(usize, std::io::Error),
    Other(&'static str),
    Owned(String),
}
pub struct Pair(std::mem::ManuallyDrop<(Option<Arc<Complex>>, Option<Arc<Complex>>)>);
#[inline(never)]
unsafe fn pair_drop(p: &mut Pair) {
    std::mem::ManuallyDrop::drop(&mut p.0)
}
impl Drop for Pair {
    fn drop(&mut self) {
        unsafe { pair_drop(self) }
    }
}
#[repr(C)]
pub struct Large(u8, std::mem::ManuallyDrop<Err18>);
#[no_mangle]
pub unsafe fn second(p: &mut Result<Pair, Err18>) {
    std::ptr::drop_in_place(p)
}
#[no_mangle]
pub unsafe fn other(p: &mut Large) {
    if p.0 != 0 {
        std::mem::ManuallyDrop::drop(&mut p.1)
    }
}
#[no_mangle]
pub unsafe fn third(p: &mut Pair) {
    std::ptr::drop_in_place(p)
}
#[no_mangle]
pub unsafe fn io(p: &mut std::io::Error) {
    std::ptr::drop_in_place(p)
}
#[no_mangle]
pub static RELEASE: unsafe fn(&mut Pair) = pair_drop;
