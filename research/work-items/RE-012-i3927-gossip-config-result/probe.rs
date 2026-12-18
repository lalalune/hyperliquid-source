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
pub struct Error([usize; 5]);
#[repr(C)]
pub struct Tree([usize; 3]);
extern "Rust" {
    fn error(p: *mut Error);
    fn tree(p: *mut Tree);
}
impl Drop for Error {
    #[inline(never)]
    fn drop(&mut self) {
        unsafe { error(self) }
    }
}
impl Drop for Tree {
    #[inline(never)]
    fn drop(&mut self) {
        unsafe { tree(self) }
    }
}
#[repr(C)]
pub struct Payload(Vec<u32>, Tree);
use std::mem::MaybeUninit as U;
#[repr(C)]
pub struct Reader(u32, U<Box<Error>>, U<Payload>);
#[no_mangle]
pub unsafe fn first(p: &mut Reader) {
    if p.0 == 2 {
        p.1.assume_init_drop()
    } else {
        p.2.assume_init_drop()
    }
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
#[no_mangle]
pub unsafe fn second(p: &mut U<[usize; 8]>) {
    let a = p.as_mut_ptr().cast::<u8>();
    if a.cast::<u32>().read() == 2 {
        std::ptr::drop_in_place(a.add(8).cast::<Rmp>())
    } else {
        std::ptr::drop_in_place(a.add(16).cast::<Payload>())
    }
}
