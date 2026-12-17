// MIT. Object-only probe. Allocation is deliberately unsupported.
use std::alloc::{GlobalAlloc, Layout};
struct A;
extern "C" {
    fn _rjem_sdallocx(p: *mut u8, s: usize, f: i32);
}
unsafe impl GlobalAlloc for A {
    unsafe fn alloc(&self, _: Layout) -> *mut u8 {
        std::ptr::null_mut()
    }
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        _rjem_sdallocx(p, l.size(), 0)
    }
}
#[global_allocator]
static ALLOC: A = A;
pub struct D<const N: usize>([u64; N]);
impl<const N: usize> Drop for D<N> {
    #[inline(never)]
    fn drop(&mut self) {
        if std::hint::black_box(self).0[0] == 0 {
            panic!()
        }
    }
}
#[no_mangle]
pub fn probe(x: Option<Box<D<4>>>) {
    drop(x)
}
fn main() {}
