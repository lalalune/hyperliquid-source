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
pub struct Item([usize; 7], Pair, usize, Pair, usize);
use std::mem::ManuallyDrop;
#[inline(never)]
unsafe fn elements(slice: *mut [Item]) {
    std::ptr::drop_in_place(slice)
}
#[repr(C)]
pub struct Iter(*mut Item, *mut Item, usize, *mut Item);
#[no_mangle]
pub unsafe fn second(p: &mut Iter) {
    elements(std::ptr::slice_from_raw_parts_mut(
        p.1,
        p.3.offset_from_unsigned(p.1),
    ));
    drop(Vec::from_raw_parts(
        p.0.cast::<ManuallyDrop<Item>>(),
        0,
        p.2,
    ))
}
const _: () = assert!(std::mem::size_of::<Item>() == 648);
