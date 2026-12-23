use std::mem::ManuallyDrop as M;
type Buffer = M<Option<Vec<[u8; 32]>>>;
#[repr(C)]
struct Row(
    [u8; 48],
    u32,
    [u8; 36],
    Buffer,
    [u8; 72],
    Buffer,
    [u8; 128],
    u32,
    [u8; 36],
    Buffer,
    [u8; 72],
    Buffer,
    [u8; 152],
);
impl Drop for Row {
    fn drop(&mut self) {
        unsafe {
            M::drop(&mut self.5);
            if self.1 != 2 {
                M::drop(&mut self.3)
            }
            M::drop(&mut self.11);
            if self.7 != 2 {
                M::drop(&mut self.9)
            }
        }
    }
}
#[repr(transparent)]
struct Owner(std::vec::IntoIter<Entry>);
#[repr(C)]
struct Entry([usize; 2], Vec<Row>);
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
