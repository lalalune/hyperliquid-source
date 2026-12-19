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
            if l.align() <= 16 && l.size() >= l.align() {
                _rjem_malloc(l.size())
            } else {
                _rjem_mallocx(l.size(), l.align().trailing_zeros() as i32)
            }
        }
        unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
            _rjem_sdallocx(
                p,
                l.size(),
                if l.align() <= 16 && l.size() >= l.align() {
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
#[repr(C)]
pub struct Table {
    ctrl: *mut u8,
    mask: usize,
    growth: usize,
    items: usize,
}
// Compile-only model for a live allocation. The control pointer follows the aligned buckets.
impl Drop for Table {
    fn drop(&mut self) {
        if self.mask != 0 {
            let n = self.mask + 1;
            let offset = n.wrapping_mul(8).wrapping_add(15) & !15;
            let len = offset.wrapping_add(n + 16);
            if len != 0 {
                unsafe {
                    std::alloc::dealloc(
                        self.ctrl.sub(offset),
                        std::alloc::Layout::from_size_align_unchecked(len, 16),
                    )
                }
            }
        }
    }
}
pub struct Map {
    pub table: Table,
    pub rows: Vec<[u64; 12]>,
}
#[no_mangle]
pub unsafe fn first(p: &mut Map) {
    std::ptr::drop_in_place(p)
}
