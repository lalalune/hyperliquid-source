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
type V = std::borrow::Cow<'static, [[usize; 4]]>;
#[repr(C)]
pub struct Pair(
    u32,
    [u32; 9],
    ManuallyDrop<V>,
    [usize; 9],
    ManuallyDrop<V>,
    [usize; 16],
);
impl Drop for Pair {
    fn drop(&mut self) {
        unsafe {
            ManuallyDrop::drop(&mut self.4);
            if self.0 != 2 {
                ManuallyDrop::drop(&mut self.2);
            }
        }
    }
}
#[repr(C)]
pub struct Item([usize; 6], Pair, Pair, [usize; 3]);
#[repr(C)]
pub struct A([usize; 2], Vec<Item>);
#[repr(C)]
pub struct B(usize, Vec<ItemB>);
#[repr(C)]
pub struct ItemB([usize; 6], Pair, Pair, usize);
use std::mem::ManuallyDrop;
#[inline(never)]
unsafe fn elements<T>(v: &mut Vec<T>) {
    std::ptr::drop_in_place(v.as_mut_slice());
}
unsafe fn release<T>(v: &mut Vec<T>) {
    elements(v);
    drop(Vec::from_raw_parts(
        v.as_mut_ptr().cast::<ManuallyDrop<T>>(),
        0,
        v.capacity(),
    ))
}
#[no_mangle]
pub unsafe fn first(p: *mut Vec<A>) {
    release(&mut *p)
}
#[no_mangle]
pub unsafe fn second(p: *mut Vec<B>) {
    release(&mut *p)
}
#[no_mangle]
pub static KEEP_A: unsafe fn(&mut Vec<A>) = elements::<A>;
#[no_mangle]
pub static KEEP_B: unsafe fn(&mut Vec<B>) = elements::<B>;
