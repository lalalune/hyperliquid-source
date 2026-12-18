#[cfg(not(test))]
mod allocator {
    use std::alloc::{GlobalAlloc, Layout};
    struct SizedAlloc;
    extern "C" {
        fn _rjem_mallocx(size: usize, flags: i32) -> *mut u8;
        fn _rjem_sdallocx(ptr: *mut u8, size: usize, flags: i32);
    }
    unsafe impl GlobalAlloc for SizedAlloc {
        unsafe fn alloc(&self, l: Layout) -> *mut u8 {
            _rjem_mallocx(
                l.size(),
                if l.align() <= 16 && l.size() >= l.align() {
                    0
                } else {
                    l.align().trailing_zeros() as i32
                },
            )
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
pub struct Pair([usize; 2], Option<Vec<[u64; 6]>>, Row);
#[no_mangle]
pub unsafe fn second(p: &mut Pair) {
    std::ptr::drop_in_place(p)
}
#[repr(C)]
pub struct Row(&'static [unsafe fn(*mut u64, u64, u64); 5], u64, u64, u64);
impl Drop for Row {
    fn drop(&mut self) {
        unsafe { self.0[4](&mut self.3, self.1, self.2) }
    }
}
