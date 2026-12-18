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
                if l.align() <= 16 && l.align() <= l.size() {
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
                if l.align() <= 16 && l.align() <= l.size() {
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
use std::collections::BTreeMap;
#[repr(C)]
pub struct Row<const N: usize>(Box<dyn std::any::Any>, [usize; N]);
#[repr(C)]
pub struct Optional(bool, std::mem::ManuallyDrop<Vec<Row<4>>>);
#[no_mangle]
pub unsafe fn first(p: &mut Optional) {
    if p.0 {
        std::mem::ManuallyDrop::drop(&mut p.1)
    }
}
#[repr(C)]
pub struct State(Vec<Row<7>>, BTreeMap<usize, usize>);
#[no_mangle]
pub unsafe fn second(p: &mut State) {
    std::ptr::drop_in_place(p)
}
#[no_mangle]
pub unsafe fn extra(p: &mut BTreeMap<usize, usize>) {
    std::ptr::drop_in_place(p)
}
