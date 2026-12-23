#[repr(C)]
struct Body(usize, usize, usize, usize);
extern "C-unwind" {
    fn drop_inner(p: &mut Body);
}
impl Drop for Body {
    #[inline(never)]
    fn drop(&mut self) {
        unsafe { drop_inner(self) }
    }
}
#[repr(C)]
struct ResultPair(String, Body);
unsafe fn build(p: *mut ResultPair) -> *mut ResultPair {
    let b = Body(0, 8, 0, 0);
    std::ptr::addr_of_mut!((*p).0).write("vtg".to_owned());
    std::ptr::addr_of_mut!((*p).1).write(b);
    p
}
fn main() {
    std::hint::black_box(build as *const ());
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
