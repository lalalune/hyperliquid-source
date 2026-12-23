extern "C-unwind" {
    fn consume(out: *mut usize, p: *const u8, n: usize);
}
#[inline(never)]
unsafe fn forward(out: *mut usize, p: *const u8, n: usize) {
    consume(out, p, n)
}
#[inline(never)]
unsafe fn build<const WRAP: bool>(out: *mut usize, src: &[u8; 32]) -> *mut usize {
    let mut x = Vec::<u8>::with_capacity(32);
    let mut tmp = Vec::<usize>::with_capacity(4);
    tmp.push(32);
    x.extend_from_slice(src);
    drop(tmp);
    if WRAP {
        forward(out.add(4), x.as_ptr(), 32);
        out.add(1).write(1usize << 63);
        out.add(2).cast::<*const u8>().write(b"address".as_ptr());
        out.add(3).write(7);
        out.cast::<u8>().write(0);
    } else {
        forward(out, x.as_ptr(), 32);
    }
    out
}
fn main() {
    std::hint::black_box(build::<true> as *const ());
    std::hint::black_box(build::<false> as *const ());
    std::hint::black_box(forward as *const ());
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
