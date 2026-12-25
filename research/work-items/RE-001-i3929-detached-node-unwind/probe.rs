use std::ptr::NonNull;
type Link = Option<NonNull<Node>>;
#[repr(C)]
struct Node(Buffer, Link, Link);
#[repr(transparent)]
struct Buffer(Vec<[u64; 7]>);
#[repr(C)]
struct Owner(Link, Link, usize);
extern "C-unwind" {
    fn cleanup(p: *mut u8);
    fn rest(p: *mut u8);
}
impl Drop for Buffer {
    #[inline(never)]
    fn drop(&mut self) {
        unsafe { cleanup((self as *mut Self).cast()) }
    }
}
struct Guard<'a>(&'a mut Owner);
impl Drop for Guard<'_> {
    #[inline(never)]
    fn drop(&mut self) {
        unsafe { rest((self.0 as *mut Owner).cast()) }
    }
}
impl Drop for Owner {
    #[inline(always)]
    fn drop(&mut self) {
        unsafe {
            let g = Guard(self);
            let mut remaining = g.0 .2;
            while let Some(node) = g.0 .0 {
                let item = Box::from_raw(node.as_ptr());
                g.0 .0 = item.1;
                if let Some(mut n) = item.1 {
                    n.as_mut().2 = None
                } else {
                    g.0 .1 = None
                }
                remaining = remaining.wrapping_sub(1);
                g.0 .2 = remaining;
                drop(item);
            }
            std::mem::forget(g);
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
