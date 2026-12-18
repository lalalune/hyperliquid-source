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
pub struct Payload([usize; 60]);
impl Drop for Payload {
    #[inline(never)]
    fn drop(&mut self) {
        extern "Rust" {
            fn finish(p: *mut Payload);
        }
        unsafe { finish(self) }
    }
}
#[repr(C)]
pub struct Transaction([usize; 10], Payload);
#[repr(u64)]
pub enum List {
    Full(Vec<Transaction>),
    Hashes(Vec<[u8; 32]>),
    Other,
}
#[inline(never)]
unsafe fn full(p: *mut Vec<Transaction>) {
    std::ptr::drop_in_place(p)
}
#[no_mangle]
pub unsafe fn release(p: &mut List) {
    match p {
        List::Full(v) => full(v),
        List::Hashes(h) => std::ptr::drop_in_place(h),
        _ => (),
    }
}
