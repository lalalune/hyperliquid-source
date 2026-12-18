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
use std::mem::ManuallyDrop as M;
#[repr(C)]
struct Part<const N: usize>([usize; N]);
extern "Rust" {
    fn finish_a(p: *mut Part<58>);
    fn finish_b(p: *mut Part<9>);
    fn finish_c(p: *mut Part<23>);
}
impl<const N: usize> Drop for Part<N> {
    #[inline(never)]
    fn drop(&mut self) {
        unsafe {
            match N {
                58 => finish_a((self as *mut Self).cast()),
                9 => finish_b((self as *mut Self).cast()),
                23 => finish_c((self as *mut Self).cast()),
                _ => unreachable!(),
            }
        }
    }
}
struct Guard<'a, T>(&'a mut M<T>);
impl<T> Drop for Guard<'_, T> {
    fn drop(&mut self) {
        unsafe { M::drop(self.0) }
    }
}
struct Reset<'a>(&'a mut [u8; 2]);
impl Drop for Reset<'_> {
    fn drop(&mut self) {
        *self.0 = [0; 2]
    }
}
#[repr(C)]
pub struct Child(
    M<String>,
    M<String>,
    M<String>,
    M<String>,
    [usize; 6],
    M<Part<23>>,
    M<String>,
    M<Part<9>>,
    M<String>,
    M<Part<58>>,
    u8,
    [u8; 2],
);
impl Drop for Child {
    #[inline(never)]
    fn drop(&mut self) {
        unsafe {
            match self.10 {
                0 => {
                    M::drop(&mut self.0);
                    M::drop(&mut self.1)
                }
                3 => {
                    let _pair = (Guard(&mut self.3), Guard(&mut self.2));
                    let _reset = Reset(&mut self.11);
                    let _c = Guard(&mut self.5);
                    let _x = Guard(&mut self.6);
                    let _b = Guard(&mut self.7);
                    let _y = Guard(&mut self.8);
                    M::drop(&mut self.9);
                }
                _ => {}
            }
        }
    }
}
#[repr(C)]
pub struct State(M<String>, M<String>, M<Child>, u8);
#[no_mangle]
pub unsafe fn second(p: &mut State) {
    match p.3 {
        0 => {
            M::drop(&mut p.0);
            M::drop(&mut p.1)
        }
        3 => M::drop(&mut p.2),
        _ => {}
    }
}
