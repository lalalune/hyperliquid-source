#![allow(dead_code)]
use std::mem::ManuallyDrop as Hold;
type Item = [usize; 31];
extern "C-unwind" {
    fn other(p: *mut u32);
    fn release(p: *mut Item, n: usize);
}
#[inline(never)]
fn rest(p: &mut Owner) {
    unsafe { other(&mut p.0) }
}
#[inline(never)]
unsafe fn run(p: *mut Item, n: usize) {
    release(p, n)
}
struct Second(*mut Item, usize);
impl Drop for Second {
    #[inline(always)]
    fn drop(&mut self) {
        unsafe { run(self.0, self.1) }
    }
}
#[repr(C)]
struct Ring(usize, *mut Item, usize, usize);
impl Drop for Ring {
    #[inline(always)]
    fn drop(&mut self) {
        unsafe {
            if self.0 != 0 {
                std::alloc::dealloc(
                    self.1.cast(),
                    Layout::from_size_align_unchecked(self.0.wrapping_mul(248), 8),
                )
            }
        }
    }
}
#[repr(C)]
struct Active(Ring);
impl Drop for Active {
    #[inline(always)]
    fn drop(&mut self) {
        unsafe {
            let Ring(cap, _, head, n) = self.0;
            let [a, b, c] = if n == 0 {
                [0, 0, 0]
            } else {
                let a = if head >= cap {
                    head.wrapping_sub(cap)
                } else {
                    head
                };
                let cut = cap.wrapping_sub(a);
                if n > cut {
                    [a, cap, n.wrapping_sub(cut)]
                } else {
                    [a, a.wrapping_add(n), 0]
                }
            };
            let p = self.0 .1;
            let _tail = Second(p, c);
            run(p.add(a), b.wrapping_sub(a));
        }
    }
}
#[repr(C)]
struct Owner(u32, Hold<Active>);
impl Drop for Owner {
    #[inline(always)]
    fn drop(&mut self) {
        if self.0 == 2 {
            unsafe { Hold::drop(&mut self.1) }
        } else {
            rest(self)
        }
    }
}
#[repr(C)]
struct Other(u32, Hold<Active>);
impl Drop for Other {
    #[inline(always)]
    fn drop(&mut self) {
        if self.0 == 3 {
            unsafe { Hold::drop(&mut self.1) }
        } else {
            unsafe { other(&mut self.0) }
        }
    }
}
fn main() {
    std::hint::black_box(std::ptr::drop_in_place::<Other> as *const ());
    std::hint::black_box(std::ptr::drop_in_place::<Owner> as *const ());
}
use std::alloc::{GlobalAlloc, Layout};
extern "C" {
    fn malloc(size: usize) -> *mut u8;
    fn sdallocx(p: *mut u8, size: usize, flags: i32);
}
struct Jemalloc;
unsafe impl GlobalAlloc for Jemalloc {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        malloc(l.size())
    }
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        std::hint::assert_unchecked(!p.is_null() && l.size() != 0);
        sdallocx(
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
static ALLOCATOR: Jemalloc = Jemalloc;
