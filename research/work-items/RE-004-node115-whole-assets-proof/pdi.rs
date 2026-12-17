#[repr(C)]
pub struct Meta {
    pad: [u64; 10],
    pdi: u64,
}
#[inline(never)]
fn gather<F: FnMut(u64) -> u64>(m: std::iter::Map<std::ops::Range<u64>, F>) -> Vec<u64> {
    m.collect()
}
fn expose<F: FnMut(u64) -> u64>(_: F) -> *const () {
    gather::<F> as *const ()
}
#[no_mangle]
pub fn entry(meta: &Meta) -> *const () {
    expose(move |i| meta.pdi * 10000 + i)
}
use std::alloc::{GlobalAlloc, Layout};
struct Heap;
extern "C" {
    fn _rjem_mallocx(n: usize, flags: i32) -> *mut u8;
    fn _rjem_malloc(n: usize) -> *mut u8;
    fn _rjem_sdallocx(p: *mut u8, n: usize, flags: i32);
}
unsafe impl GlobalAlloc for Heap {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        if l.align() <= 16 && l.align() <= l.size() {
            _rjem_malloc(l.size())
        } else {
            _rjem_mallocx(l.size(), l.align().trailing_zeros() as i32)
        }
    }
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        _rjem_sdallocx(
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
static HEAP: Heap = Heap;
