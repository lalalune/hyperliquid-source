use std::collections::HashMap;
#[repr(C)]
struct Item([u64; 76]);
extern "C" {
    fn finish(p: *mut Item);
}
impl Drop for Item {
    #[inline(never)]
    fn drop(&mut self) {
        unsafe { finish(self) }
    }
}
#[repr(C)]
struct Owner(
    u64,
    HashMap<
        [u64; 3],
        Item,
        std::hash::BuildHasherDefault<std::collections::hash_map::DefaultHasher>,
    >,
);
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
