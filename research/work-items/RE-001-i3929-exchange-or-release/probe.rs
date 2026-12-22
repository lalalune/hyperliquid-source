#![allow(dead_code)]
use std::ptr::NonNull;
use std::sync::atomic::{fence, AtomicUsize, Ordering};
macro_rules! token {
    ($t:ident,$f:ident,$abi:literal) => {
        extern $abi {
            fn $f(p: *mut NonNull<AtomicUsize>);
        }
        #[repr(transparent)]
        struct $t(NonNull<AtomicUsize>);
        impl Drop for $t {
            #[inline(always)]
            fn drop(&mut self) {
                unsafe {
                    if self.0.as_ref().fetch_sub(1, Ordering::Release) == 1 {
                        fence(Ordering::Acquire);
                        $f(&mut self.0)
                    }
                }
            }
        }
    };
}
token!(Handle, release, "C");
extern "C-unwind" {
    fn other(p: *mut usize);
}
struct Other(usize);
impl Drop for Other {
    #[inline(never)]
    fn drop(&mut self) {
        unsafe { other(&mut self.0) }
    }
}
#[repr(C)]
struct Payload(Handle, std::mem::ManuallyDrop<Option<Box<[u8]>>>);
impl Drop for Payload {
    #[inline(always)]
    fn drop(&mut self) {
        unsafe { std::mem::ManuallyDrop::drop(&mut self.1) }
    }
}
use std::mem::ManuallyDrop as Hold;
#[repr(C)]
struct Table([usize; 4], unsafe fn(*mut State));
#[repr(C)]
struct State(AtomicUsize, usize, *const Table);
#[repr(C)]
struct Owner(Hold<Payload>, [usize; 4], *mut State, u8);
impl Drop for Owner {
    #[inline(always)]
    fn drop(&mut self) {
        unsafe {
            match self.3 {
                3 => {
                    let p = self.2;
                    if (*p)
                        .0
                        .compare_exchange(204, 132, Ordering::AcqRel, Ordering::Acquire)
                        .is_err()
                    {
                        ((*(*p).2).1)(p)
                    }
                }
                0 => Hold::drop(&mut self.0),
                _ => (),
            }
        }
    }
}
fn main() {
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
