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
pub struct External([usize; 5]);
extern "Rust" {
    fn small(p: *mut External);
}
impl Drop for External {
    #[inline(never)]
    fn drop(&mut self) {
        unsafe { small(self) }
    }
}
#[repr(C)]
pub struct Rows<T>(
    std::mem::MaybeUninit<Box<T>>,
    usize,
    usize,
    *mut [usize; 12],
);
#[no_mangle]
pub unsafe fn third(p: &mut Rows<Nested>) {
    if p.2 == 1 << 63 {
        p.0.assume_init_drop()
    } else {
        drop(Vec::from_raw_parts(p.3, 0, p.2))
    }
}
#[no_mangle]
pub unsafe fn fourth(p: &mut Rows<External>) {
    if p.2 == 1 << 63 {
        p.0.assume_init_drop()
    } else {
        drop(Vec::from_raw_parts(p.3, 0, p.2))
    }
}
