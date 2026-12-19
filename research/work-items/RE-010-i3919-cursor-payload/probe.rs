#[cfg(not(test))]
mod allocator {
    use std::alloc::{GlobalAlloc, Layout};
    struct SizedAlloc;
    extern "C" {
        fn _rjem_mallocx(size: usize, flags: i32) -> *mut u8;
        fn _rjem_malloc(size: usize) -> *mut u8;
        fn _rjem_sdallocx(ptr: *mut u8, size: usize, flags: i32);
    }
    unsafe impl GlobalAlloc for SizedAlloc {
        #[inline]
        unsafe fn alloc(&self, l: Layout) -> *mut u8 {
            std::hint::assert_unchecked(l.size() != 0);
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
    static A: SizedAlloc = SizedAlloc;
}
use std::mem::ManuallyDrop;
type Rows = Vec<[u64; 4]>;
#[repr(C)]
pub struct Node(String, String, Vec<Node>, String, [u64; 9]);
#[repr(C)]
pub struct Payload(Node, Tail);
#[repr(C)]
pub struct Shifted(Node, Tail);
#[repr(transparent)]
struct Tail(ManuallyDrop<Option<Rows>>);
impl Drop for Tail {
    // The initialized field is released exactly once on either exit.
    #[inline(always)]
    fn drop(&mut self) {
        unsafe { ManuallyDrop::drop(&mut self.0) }
    }
}
pub enum Data {
    Shift(u64, Shifted),
    Plain(Payload, [u64; 2]),
    None,
}
#[no_mangle]
pub fn first() -> unsafe fn(*mut Data) {
    std::ptr::drop_in_place::<Data>
}
