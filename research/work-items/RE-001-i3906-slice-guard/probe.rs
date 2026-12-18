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
#[inline(never)]
unsafe fn items(p: *mut [Row]) {
    std::ptr::drop_in_place(p)
}
#[repr(C)]
pub struct Raw(*mut Row, usize, usize);
#[no_mangle]
pub unsafe fn second(p: &mut Raw) {
    let v = Vec::from_raw_parts(p.0.cast::<std::mem::ManuallyDrop<Row>>(), 0, p.2);
    items(std::ptr::slice_from_raw_parts_mut(p.0, p.1));
    drop(v)
}
use std::collections::{BTreeMap, VecDeque};
type Row = (
    Result<VecDeque<[u64; 4]>, BTreeMap<u64, [u64; 3]>>,
    [u64; 7],
);
const _: () = assert!(std::mem::size_of::<Row>() == 88);
