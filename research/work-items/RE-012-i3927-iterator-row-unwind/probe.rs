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
use std::mem::ManuallyDrop;
#[repr(C)]
pub struct Element([usize; 21]);
impl Drop for Element {
    #[inline(never)]
    fn drop(&mut self) {
        extern "Rust" {
            fn finish(p: *mut Element);
        }
        unsafe { finish(self) }
    }
}
#[repr(C)]
pub struct Prefix(String, String, Vec<Element>, String, [usize; 9]);
#[repr(C)]
pub struct Row(
    ManuallyDrop<Prefix>,
    ManuallyDrop<Option<Vec<[u8; 32]>>>,
    [usize; 13],
);
#[inline(never)]
unsafe fn prefix(p: *mut Prefix) {
    std::ptr::drop_in_place(p)
}
impl Drop for Row {
    #[inline(always)]
    fn drop(&mut self) {
        unsafe {
            ManuallyDrop::drop(&mut self.1);
            prefix(&mut *self.0);
        }
    }
}
#[no_mangle]
pub unsafe fn release(p: *mut std::vec::IntoIter<Row>) {
    std::ptr::drop_in_place(p)
}

const _: () = {
    assert!(std::mem::size_of::<Element>() == 168);
    assert!(std::mem::offset_of!(Row, 1) == 168);
    assert!(std::mem::size_of::<Row>() == 296);
};
