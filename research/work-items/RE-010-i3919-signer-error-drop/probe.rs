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
pub enum Error {
    Nested(Box<Nested>),
    A,
    B,
    C,
    D,
    Text(String),
}
#[repr(transparent)]
pub struct Payload(std::mem::ManuallyDrop<Error>);
impl Drop for Payload {
    #[inline(never)]
    fn drop(&mut self) {
        unsafe { std::mem::ManuallyDrop::drop(&mut self.0) }
    }
}
#[repr(transparent)]
pub struct Trace(std::mem::ManuallyDrop<std::sync::LazyLock<(Vec<std::io::Error>, usize)>>);
impl Drop for Trace {
    #[inline(never)]
    fn drop(&mut self) {
        unsafe { std::mem::ManuallyDrop::drop(&mut self.0) }
    }
}
#[repr(C, u32)]
pub enum Choice {
    A,
    B,
    C(Trace),
    D,
}
#[repr(C)]
pub struct Routed(usize, Choice, Payload);
#[no_mangle]
pub fn boxed(p: Box<Routed>) {
    drop(p)
}
