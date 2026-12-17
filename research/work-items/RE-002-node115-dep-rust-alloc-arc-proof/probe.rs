// Compile-only ABI model. No allocator or payload implementation is linked.
use std::{
    alloc::{GlobalAlloc, Layout},
    sync::Arc,
};
struct Backend;
extern "C" {
    fn sdallocx(p: *mut u8, n: usize, f: i32);
    fn allocate(n: usize, align: usize) -> *mut u8;
}
unsafe impl GlobalAlloc for Backend {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        allocate(l.size(), l.align())
    }
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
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
static A: Backend = Backend;
pub struct Payload(pub [u64; 26]);
extern "C-unwind" {
    fn cleanup(p: *mut u64);
}
#[inline(never)]
fn destroy(p: &mut Payload) {
    unsafe { cleanup(p.0.as_mut_ptr()) }
}
impl Drop for Payload {
    fn drop(&mut self) {
        destroy(self)
    }
}
pub fn release(x: Arc<Payload>) {
    drop(x)
}
