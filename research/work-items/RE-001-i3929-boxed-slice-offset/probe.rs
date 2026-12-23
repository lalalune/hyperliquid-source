#[repr(C)]
struct Owner(usize, usize, [usize; 4]);
extern "C-unwind" {
    fn finish(p: *mut usize);
}
#[inline(never)]
fn release(s: &mut [usize; 4]) {
    unsafe { finish(s.as_mut_ptr()) }
}
impl Drop for Owner {
    #[inline(always)]
    fn drop(&mut self) {
        if self.1 != 0 {
            release(&mut self.2)
        }
    }
}
#[inline(never)]
fn release_slice(v: Box<[Owner]>) {
    drop(v)
}
fn main() {
    std::hint::black_box(release_slice as *const ());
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
