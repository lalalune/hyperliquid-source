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
#[repr(u64)]
pub enum Inner {
    A,
    B,
}
#[repr(C)]
pub struct Items(Inner, [usize; 4], Vec<Row>, [usize; 2]);
pub enum Record {
    Empty,
    Items(Items),
    Text(String),
}
pub struct Row(pub fn(&mut Row), pub [usize; 2]);
impl Drop for Row {
    #[inline(never)]
    fn drop(&mut self) {
        (self.0)(self)
    }
}
#[no_mangle]
pub unsafe fn second(p: &mut Record) {
    std::ptr::drop_in_place(p)
}
#[no_mangle]
pub unsafe fn rows(p: &mut Vec<Row>) {
    std::ptr::drop_in_place(p)
}
const _: () = assert!(std::mem::size_of::<Record>() == 80);
