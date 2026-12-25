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
token!(First, slow, "C-unwind");
use std::mem::ManuallyDrop as Hold;
struct Fields(Hold<First>, (Hold<String>, usize));
struct Pending<'a>(usize, &'a mut Hold<String>);
impl Drop for Pending<'_> {
    #[inline(always)]
    fn drop(&mut self) {
        unsafe {
            if self.0 != 0 {
                std::alloc::dealloc(
                    self.1.as_mut_ptr(),
                    Layout::from_size_align_unchecked(self.0, 1),
                )
            }
        }
    }
}
impl Drop for Fields {
    #[inline(always)]
    fn drop(&mut self) {
        let _pending = Pending(self.1 .0.capacity(), &mut self.1 .0);
        unsafe { Hold::drop(&mut self.0) }
    }
}
enum Owner {
    Empty,
    Payload(Option<Fields>),
    Dynamic(Box<dyn Send>),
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
