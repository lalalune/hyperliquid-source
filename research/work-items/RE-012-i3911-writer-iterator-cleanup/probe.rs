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
pub struct Writer(String, String, [usize; 16]);
#[repr(C)]
pub struct Row(usize, String, RowTail, [usize; 5]);
#[repr(C)]
pub struct Task(
    usize,
    usize,
    *mut u8,
    usize,
    ManuallyDrop<Writer>,
    [usize; 5],
);
impl Drop for Task {
    #[inline(always)]
    fn drop(&mut self) {
        unsafe {
            if (self.1 as isize) <= isize::MIN + 1 {
                return;
            }
            drop(Vec::from_raw_parts(self.2, 0, self.1));
            writer(&mut *self.4)
        }
    }
}
#[repr(C)]
pub struct Outer(Task, ManuallyDrop<std::vec::IntoIter<Row>>);
#[inline(never)]
unsafe fn remaining(p: *mut std::vec::IntoIter<Row>) {
    std::ptr::drop_in_place(p)
}
impl Drop for Outer {
    fn drop(&mut self) {
        unsafe { remaining(&mut *self.1) }
    }
}
#[no_mangle]
pub unsafe fn release(p: *mut Outer) {
    std::ptr::drop_in_place(p)
}
impl Drop for Writer {
    #[inline(never)]
    fn drop(&mut self) {
        extern "Rust" {
            fn flush(p: *mut Writer);
        }
        unsafe { flush(self) }
    }
}
#[repr(C)]
pub struct RowTail(String, String, [usize; 16]);
impl Drop for RowTail {
    #[inline(never)]
    fn drop(&mut self) {
        extern "Rust" {
            fn finish_row(p: *mut RowTail);
        }
        unsafe { finish_row(self) }
    }
}
const _: () = {
    assert!(std::mem::size_of::<Row>() == 248);
    assert!(std::mem::offset_of!(Outer, 1) == 248);
};
#[inline(never)]
unsafe fn writer(p: *mut Writer) {
    std::ptr::drop_in_place(p)
}
