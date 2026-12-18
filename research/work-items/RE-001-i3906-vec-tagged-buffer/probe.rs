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
pub struct Row(u8, std::mem::MaybeUninit<String>, [usize; 2]);
// Layout invariant: tags >= 4 carry an initialized String.
// The probe is compiled to an object only.
impl Drop for Row {
    fn drop(&mut self) {
        if self.0 >= 4 {
            unsafe { self.1.assume_init_drop() }
        }
    }
}
/// # Safetyn/// Every row must uphold the tag invariant. The caller must preventn/// any later use or second drop of the vector.
#[no_mangle]
pub unsafe fn first(p: &mut Vec<Row>) {
    std::ptr::drop_in_place(p)
}
