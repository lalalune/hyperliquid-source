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
use std::{collections::VecDeque, hint::black_box};
#[repr(C)]
struct Row([u64; 3], Vec<u64>);
fn main() {
    black_box(VecDeque::<Row>::clone as *const ());
}
impl Clone for Row {
    #[inline(always)]
    fn clone(&self) -> Self {
        // SAFETY: Vec<u64> allocations cannot exceed isize::MAX bytes.
        unsafe {
            std::hint::assert_unchecked(self.1.len() <= isize::MAX as usize / size_of::<u64>());
        }
        Self(self.0, self.1.as_slice().to_vec())
    }
}
