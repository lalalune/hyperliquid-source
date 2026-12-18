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
#[repr(u8)]
pub enum Rmp {
    A(Owned),
    B(Owned),
    C,
    D,
    E,
    F(String),
    G(String),
    H,
    I,
}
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
#[cfg(row328)]
const N: usize = 39;
#[cfg(row352)]
const N: usize = 42;
#[cfg(row512)]
const N: usize = 64;
#[cfg(row1296)]
const N: usize = 162;
#[repr(C)]
pub struct Payload([usize; N]);
extern "Rust" {
    fn release(p: *mut Payload);
}
impl Drop for Payload {
    #[inline(never)]
    fn drop(&mut self) {
        unsafe { release(self) }
    }
}
#[repr(C)]
pub struct Row([usize; if N < 64 { 2 } else { 0 }], Payload);
#[cfg(not(prefixed))]
type Input = Vec<Row>;
#[cfg(all(prefixed, row328))]
type Input = (u64, u64, Vec<Row>);
#[cfg(all(prefixed, row352))]
type Input = (u64, u64, u64, Vec<Row>);
#[no_mangle]
pub unsafe fn first(p: &mut Result<Input, Rmp>) {
    std::ptr::drop_in_place(p)
}
