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
pub struct Owned(std::mem::ManuallyDrop<std::io::Error>);
impl Drop for Owned {
    fn drop(&mut self) {
        unsafe { dispose(std::mem::ManuallyDrop::take(&mut self.0)) }
    }
}
#[inline(never)]
fn dispose(p: std::io::Error) {
    drop(p)
}
#[repr(C, u64)]
pub enum Nested {
    Text(Box<str>),
    Other(Owned),
    Empty([usize; 4]),
}
#[repr(C)]
pub struct Large([usize; 1269]);
#[repr(C)]
pub struct External([usize; 5]);
extern "Rust" {
    fn large(p: *mut Large);
    fn small(p: *mut External);
}
impl Drop for Large {
    #[inline(never)]
    fn drop(&mut self) {
        unsafe { large(self) }
    }
}
impl Drop for External {
    #[inline(never)]
    fn drop(&mut self) {
        unsafe { small(self) }
    }
}
#[no_mangle]
pub fn first(p: Result<Box<Large>, Box<External>>) {
    drop(p)
}
#[no_mangle]
pub fn second(p: Result<Box<Large>, Box<Nested>>) {
    drop(p)
}
