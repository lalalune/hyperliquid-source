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
use std::mem::MaybeUninit as U;
#[repr(C)]
pub struct Tail(Vec<u64>, [usize; 2], Option<Vec<[usize; 4]>>);
#[repr(C)]
pub struct State<const N: usize>(u32, U<Box<Nested>>, [usize; N], U<Tail>);
#[repr(C)]
pub struct Reverse(U<Box<Nested>>, u32, [usize; 5], U<Tail>);
unsafe fn release<const N: usize>(p: &mut State<N>) {
    if p.0 == 2 {
        p.1.assume_init_drop()
    } else {
        p.3.assume_init_drop()
    }
}
#[no_mangle]
pub unsafe fn first(p: &mut State<4>) {
    release(p)
}
#[no_mangle]
pub unsafe fn second(p: &mut State<8>) {
    release(p)
}
#[no_mangle]
pub unsafe fn third(p: &mut Reverse) {
    if p.1 == 2 {
        p.0.assume_init_drop()
    } else {
        p.3.assume_init_drop()
    }
}
