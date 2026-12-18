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
type Iter<T> = Option<std::vec::IntoIter<T>>;
#[repr(C)]
pub struct Pair(Iter<[u64; 7]>, Iter<Row>);
#[no_mangle]
pub unsafe fn second(p: &mut Pair) {
    std::ptr::drop_in_place(p)
}
#[repr(C)]
pub struct Row(
    [u64; 5],
    Option<&'static [unsafe fn(*mut u64, u64, u64); 5]>,
    u64,
    u64,
    [u64; 16],
);
impl Drop for Row {
    fn drop(&mut self) {
        if let Some(c) = self.1 {
            unsafe { c[4](self.4.as_mut_ptr(), self.2, self.3) }
        }
    }
}
#[no_mangle]
pub unsafe fn other(p: &mut std::vec::IntoIter<Row>) {
    std::ptr::drop_in_place(p)
}
