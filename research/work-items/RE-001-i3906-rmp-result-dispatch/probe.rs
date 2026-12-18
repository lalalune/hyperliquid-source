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
use std::mem::MaybeUninit as U;
#[repr(C)]
pub struct State([usize; 40]);
extern "Rust" {
    fn success(p: *mut State);
}
impl Drop for State {
    #[inline(never)]
    fn drop(&mut self) {
        unsafe { success(self) }
    }
}
#[cfg(not(tag))]
#[no_mangle]
pub unsafe fn first(p: &mut U<State>) {
    let a = p.as_mut_ptr().cast::<usize>();
    if a.add(3).read() == 1 << 63 {
        std::ptr::drop_in_place(a.add(4).cast::<Rmp>())
    } else {
        p.assume_init_drop()
    }
}
#[cfg(tag)]
#[no_mangle]
pub unsafe fn second(p: &mut U<State>) {
    let a = p.as_mut_ptr().cast::<usize>();
    if a.cast::<u32>().read() == 135 {
        std::ptr::drop_in_place(a.add(1).cast::<Rmp>())
    } else {
        p.assume_init_drop()
    }
}
