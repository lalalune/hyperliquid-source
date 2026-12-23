// Static-only instantiation. No worker execution or allocator linkage.
#[path = "../src/child.rs"]
mod child;
use child::Request;
use std::{
    pin::Pin,
    sync::atomic::{AtomicU64, Ordering},
    task::{Context, Poll},
};
#[repr(C)]
struct Task {
    state: AtomicU64,
    unknown: usize,
    table: &'static [fn(&Task); 5],
}
struct Handle(&'static Task);
impl Drop for Handle {
    fn drop(&mut self) {
        if self
            .0
            .state
            .compare_exchange(204, 132, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            (self.0.table[4])(self.0)
        }
    }
}
impl Future for Handle {
    type Output = Result<Option<Box<String>>, String>;
    fn poll(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<Self::Output> {
        unreachable!()
    }
}
fn spawn(_: Request) -> Handle {
    unreachable!()
}
fn keep<F: Future>(_: F) -> unsafe fn(*mut F) {
    std::ptr::drop_in_place::<F>
}
pub fn probe() -> *const () {
    keep(Request::restart(String::new()).receive(spawn, |msg| Box::new(msg.to_string())))
        as *const ()
}
// Require matching jemalloc allocation and sized release with the same
// log2 alignment. The String buffers in this drop all have alignment 1.
struct Alloc;
unsafe extern "C" {
    fn _rjem_sdallocx(data: *mut u8, capacity: usize, flags: i32);
    fn _rjem_mallocx(size: usize, flags: i32) -> *mut u8;
}
unsafe impl std::alloc::GlobalAlloc for Alloc {
    unsafe fn alloc(&self, layout: std::alloc::Layout) -> *mut u8 {
        unsafe { _rjem_mallocx(layout.size(), layout.align().trailing_zeros() as i32) }
    }
    unsafe fn dealloc(&self, ptr: *mut u8, layout: std::alloc::Layout) {
        unsafe { _rjem_sdallocx(ptr, layout.size(), layout.align().trailing_zeros() as i32) }
    }
}
#[global_allocator]
static A: Alloc = Alloc;
fn main() {
    std::hint::black_box(probe());
}
