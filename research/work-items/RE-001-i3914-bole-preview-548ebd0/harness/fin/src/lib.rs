use std::alloc::{GlobalAlloc, Layout};
unsafe extern "C" {
    fn _rjem_malloc(size: usize) -> *mut u8;
    fn _rjem_mallocx(size: usize, flags: i32) -> *mut u8;
    fn _rjem_sdallocx(ptr: *mut u8, size: usize, flags: i32);
}
#[inline]
fn flags(align: usize, size: usize) -> i32 {
    if align <= 16 && align <= size {
        0
    } else {
        align.trailing_zeros() as i32
    }
}
pub struct Je;
unsafe impl GlobalAlloc for Je {
    #[inline]
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        unsafe {
            std::hint::assert_unchecked(l.size() != 0);
            let f = flags(l.align(), l.size());
            if f == 0 {
                _rjem_malloc(l.size())
            } else {
                _rjem_mallocx(l.size(), f)
            }
        }
    }
    #[inline]
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        unsafe {
            std::hint::assert_unchecked(!p.is_null());
            std::hint::assert_unchecked(l.size() != 0);
            _rjem_sdallocx(p, l.size(), flags(l.align(), l.size()))
        }
    }
}
#[global_allocator]
static A: Je = Je;
#[no_mangle]
pub extern "C" fn probe_keep() {
    bv_l1::keep();
}
