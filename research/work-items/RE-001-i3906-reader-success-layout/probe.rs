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
pub struct Shift(U<Box<Nested>>, usize, [usize; 5], U<Tail>, usize);
#[no_mangle]
pub unsafe fn first(p: &mut Shift) {
    if p.1 == 3 {
        p.0.assume_init_drop()
    } else {
        let t = std::ptr::addr_of_mut!(p.3)
            .cast::<u8>()
            .add((((p.1 as u32 == 2) as u32) << 3) as usize)
            .cast::<Tail>();
        std::ptr::drop_in_place(t);
    }
}
#[repr(C)]
pub struct Front([usize; 22]);
#[repr(C)]
pub struct Back([usize; 2]);
extern "Rust" {
    fn front(p: *mut Front);
    fn back(p: *mut Back);
}
impl Drop for Front {
    #[inline(never)]
    fn drop(&mut self) {
        unsafe { front(self) }
    }
}
impl Drop for Back {
    #[inline(never)]
    fn drop(&mut self) {
        unsafe { back(self) }
    }
}
#[repr(C)]
pub struct Both(Front, Back);
#[repr(C)]
pub struct Choice(U<Both>);
#[no_mangle]
pub unsafe fn second(p: &mut Choice) {
    if p.0.as_ptr().cast::<usize>().add(22).read() == 1 << 63 {
        std::ptr::drop_in_place(p.0.as_mut_ptr().cast::<Box<Nested>>())
    } else {
        p.0.assume_init_drop()
    }
}
