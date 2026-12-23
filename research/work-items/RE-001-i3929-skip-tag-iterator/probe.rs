#[repr(C)]
struct Owner(u16, [u16; 55]);
extern "C-unwind" {
    fn finish(p: *mut u16);
}
#[inline(never)]
fn release(s: &mut Owner) {
    unsafe { finish(&mut s.0) }
}
impl Drop for Owner {
    #[inline(always)]
    fn drop(&mut self) {
        if self.0 != 418 {
            release(self)
        }
    }
}
fn main() {
    std::hint::black_box(std::ptr::drop_in_place::<std::vec::IntoIter<Owner>> as *const ());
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
