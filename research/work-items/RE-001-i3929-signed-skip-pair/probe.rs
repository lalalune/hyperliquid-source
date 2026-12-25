use std::mem::ManuallyDrop as Hold;
#[repr(C)]
struct First([usize; 16]);
#[repr(C)]
struct Second([usize; 3]);
extern "C-unwind" {
    fn first(p: *mut usize);
    fn second(p: *mut usize);
}
impl Drop for First {
    #[inline(never)]
    fn drop(&mut self) {
        unsafe { first(self.0.as_mut_ptr()) }
    }
}
#[inline(never)]
unsafe fn release(s: &mut Second) {
    second(s.0.as_mut_ptr())
}
impl Drop for Second {
    #[inline(always)]
    fn drop(&mut self) {
        if self.0[0] != 0 {
            unsafe { release(self) }
        }
    }
}
#[repr(C)]
struct Owner(isize, *mut u8, usize, Hold<First>, Second);
impl Drop for Owner {
    #[inline(always)]
    fn drop(&mut self) {
        unsafe {
            if self.0 >= isize::MIN + 2 {
                if self.0 != 0 {
                    std::alloc::dealloc(
                        self.1,
                        Layout::from_size_align_unchecked(self.0 as usize, 1),
                    )
                }
                Hold::drop(&mut self.3)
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
